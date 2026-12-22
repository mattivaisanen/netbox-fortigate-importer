"""
Rolling an applied import back, from NetBox's own change log.

Every change the apply wrote carries the apply's request ID. Rollback walks
those change log entries newest first and undoes each: a created object is
deleted, an updated one gets its earlier data back, a deleted one is
recreated with its old ID. It runs as one request with its own request ID, so
the rollback is in the change log too.

Rollback refuses when any of those objects was changed after the import (by
someone, or by a later import): it would overwrite that newer work. Later
changes are found in the change log and, for writes that leave no change log
entry (bulk updates with QuerySet.update(), raw SQL), by comparing each
object's owned fields with what the import wrote (ManagedObject.fields). The
importer's records (ManagedObject) go back to how they were before the apply.

With netbox-change-approval, requests of the import that still wait for a
decision are withdrawn first.
"""
from __future__ import annotations

import uuid

from django.db import transaction
from django.utils import timezone
from rq.timeouts import JobTimeoutException

from . import integrations, journal
from .applier import cascade_victims, error_text, fake_request, require
from .models import ActionChoices, FortiGateBinding, ManagedObject, OutcomeChoices, PlannedChange, RunStatusChoices


class RollbackError(Exception):
    pass


def _changes(run):
    from django.contrib.contenttypes.models import ContentType

    from core.models import ObjectChange
    from extras.models import Tag

    # The import tag stays: other imports' objects may carry it. Change
    # requests the import queued are withdrawn, not deleted.
    # The FortiGate itself is the importer's record, not imported data: a
    # device the import created is unlinked from it in detach_device().
    return list(ObjectChange.objects.filter(request_id=run.apply_request_id)
                .exclude(changed_object_type=ContentType.objects.get_for_model(Tag))
                .exclude(changed_object_type=ContentType.objects.get_for_model(FortiGateBinding))
                .exclude(changed_object_type__app_label=integrations.CHANGE_APPROVAL)
                .select_related('changed_object_type').order_by('-time', '-pk'))


def later_edits(run, changes=None):
    """Objects of this import changed by something else after it: [(repr, user, time)]."""
    from core.models import ObjectChange

    changes = changes if changes is not None else _changes(run)
    if not changes:
        return []
    last = max(change.time for change in changes)
    objects = {(c.changed_object_type_id, c.changed_object_id) for c in changes}
    found = []
    later = ObjectChange.objects.filter(
        time__gt=last, changed_object_type_id__in={t for t, _ in objects},
        changed_object_id__in={i for _, i in objects},
    ).exclude(request_id=run.apply_request_id)
    for change in later.order_by('time'):
        if (change.changed_object_type_id, change.changed_object_id) in objects:
            found.append((change.object_repr, change.user_name, change.time))
    return found


def silent_edits(run):
    """
    Objects this import wrote whose owned fields no longer hold what it
    wrote, though the change log shows no later change: [repr]. Catches
    writes that skip the change log, which later_edits() cannot see.
    """
    from .mappers.base import read_field, read_m2m
    from .planner import META

    found = []
    managed = ManagedObject.objects.filter(binding_id=run.binding_id, last_run=run, confirmed=True) \
        .select_related('object_type')
    for record in managed:
        model = record.object_type.model_class()
        obj = model.objects.filter(pk=record.object_id).first() if model else None
        if obj is None:
            continue  # gone: the change log check reports a delete
        for name, written in (record.fields or {}).items():
            if name == META:
                continue
            try:
                if model._meta.get_field(name.split('.')[0]).many_to_many:
                    current = read_m2m(obj, name)
                else:
                    current = read_field(obj, name)
            except Exception:  # noqa: BLE001 - a field the model no longer has
                continue
            if current != written:
                found.append(str(obj))
                break
    return found


def missing_entries(run, changes):
    """How many objects the apply created that have no create entry in the change log."""
    from core.choices import ObjectChangeActionChoices as Action

    created = {(c.changed_object_type_id, c.changed_object_id) for c in changes if c.action == Action.ACTION_CREATE}
    rows = run.changes.filter(action=ActionChoices.CREATE, outcome__in=(OutcomeChoices.APPLIED,
                                                                         OutcomeChoices.SUBMITTED),
                              object_id__isnull=False, change_request_id__isnull=True)
    return sum(1 for row in rows.values_list('object_type_id', 'object_id') if tuple(row) not in created)


def created_objects(changes):
    """(content type pk, pk) of every object the import created."""
    from core.choices import ObjectChangeActionChoices as Action

    return {(c.changed_object_type_id, c.changed_object_id) for c in changes if c.action == Action.ACTION_CREATE}


def _undo(change, user, created=frozenset()):
    """
    Undo one change log entry as `user` (their NetBox permissions apply).
    Deleting a created object must not take anything else with it that the
    import did not create (an IP someone added to an imported interface).
    """
    from core.choices import ObjectChangeActionChoices as Action
    from utilities.serialization import deserialize_object

    model = change.changed_object_type.model_class()
    current = model.objects.filter(pk=change.changed_object_id).first()
    if change.action == Action.ACTION_CREATE:
        if current is not None:
            require(user, current, 'delete')
            victims = cascade_victims(current, created)
            if victims:
                raise RollbackError(
                    f"{change.object_repr}: deleting it would also delete newer objects: "
                    f"{', '.join(victims)}. Delete or move those objects first.")
            current.snapshot()
            current.delete()
        return
    if not change.prechange_data:
        raise RollbackError(f'{change.object_repr}: the change log has no previous values to restore')
    restored = deserialize_object(model, change.prechange_data, pk=change.changed_object_id)
    if current is None:
        action = 'add'
        require(user, model(), action)  # the model permission; constraints once saved
    else:
        action = 'change'
        require(user, current, action)
        restored.object._state.adding = False
        restored.object._state.db = current._state.db
        restored.object._prechange_snapshot = current.serialize_object()
    restored.object.full_clean()
    restored.save()
    require(user, model.objects.get(pk=change.changed_object_id), action)


def withdraw_requests(run, user):
    """Withdraw this import's change requests that wait for a decision."""
    if not integrations.has_change_approval():
        return 0
    from netbox_change_approval.models import ChangeRequest, StatusChoices

    ids = list(run.changes.filter(outcome=OutcomeChoices.SUBMITTED, change_request_id__isnull=False)
               .values_list('change_request_id', flat=True))
    count = 0
    for request in ChangeRequest.objects.filter(pk__in=ids, status=StatusChoices.PENDING):
        request.retract(user)
        count += 1
    return count


def rollback(run, user):
    from utilities.request import apply_request_processors

    if not run.can_rollback:
        raise RollbackError(f'An import with the status "{run.get_status_display()}" cannot be rolled back.')
    request_id = uuid.uuid4()
    request = fake_request(user, request_id)
    with apply_request_processors(request):
        with transaction.atomic():
            # Wait for an apply or rollback of the same FortiGate, then look again.
            if run.binding_id:
                list(FortiGateBinding.objects.select_for_update().filter(pk=run.binding_id).values_list('pk'))
            locked = type(run).objects.select_for_update().get(pk=run.pk)
            if not locked.can_rollback:
                raise RollbackError(f'An import with the status "{locked.get_status_display()}" cannot be '
                                    'rolled back.')
            # Checked under the lock, so nothing changes between check and undo.
            changes = _changes(run)
            missing = missing_entries(run, changes)
            if missing:
                raise RollbackError(
                    'The NetBox change log no longer contains the changes of this import. Missing objects: '
                    f'{missing}. They may have been deleted by the change log retention setting. A rollback '
                    'would not restore any values.')
            edits = later_edits(run, changes)
            if edits:
                names = ', '.join(sorted({repr_ for repr_, _, _ in edits})[:10])
                raise RollbackError('These objects were changed in NetBox after this import, so a rollback '
                                    f'would overwrite newer changes: {names}')
            silent = silent_edits(run)
            if silent:
                names = ', '.join(sorted(set(silent))[:10])
                raise RollbackError('These objects were changed in NetBox after this import without a change '
                                    'log entry, for example by a script or a plugin. A rollback would '
                                    f'overwrite these changes: {names}')
            newer = run.binding.runs.filter(applied__gt=run.applied).exclude(pk=run.pk) if run.binding_id else None
            if newer is not None and newer.exclude(status=RunStatusChoices.ROLLED_BACK).exists():
                raise RollbackError('A later import of this FortiGate was applied. Roll back that import first.')
            withdraw_requests(run, user)
            detach_device(run, changes)
            created = created_objects(changes)
            created |= journal.own_entries(created)
            for change in changes:
                try:
                    _undo(change, user, created)
                except (RollbackError, JobTimeoutException):
                    raise
                except Exception as exc:  # noqa: BLE001
                    raise RollbackError(f'{change.object_repr}: {error_text(exc)}') from exc
            kept = restore_records(run)
            run.error = (f'Changes that an approver approved and applied later are not rolled back: {kept}. '
                         'If necessary, undo them in NetBox.') if kept else ''
            run.status = RunStatusChoices.ROLLED_BACK
            run.rolled_back = timezone.now()
            run.rollback_request_id = request_id
            run.save()
    journal.rolled_back(run, user)
    return len(changes)


def detach_device(run, changes):
    """
    When the import created the FortiGate's device, unlink it before it is
    deleted. The FortiGate keeps how to create it, for the next apply.
    """
    from django.contrib.contenttypes.models import ContentType

    from core.choices import ObjectChangeActionChoices as Action
    from dcim.models import Device

    binding = FortiGateBinding.objects.filter(pk=run.binding_id).first()
    if binding is None or binding.device_id is None:
        return
    device_type = ContentType.objects.get_for_model(Device)
    created = any(c.action == Action.ACTION_CREATE and c.changed_object_type_id == device_type.pk and
                  c.changed_object_id == binding.device_id for c in changes)
    if created:
        binding.snapshot()
        binding.device = None
        binding.virtual_chassis = None
        binding.save()


def approved_later(run):
    """
    Changes that waited for approval and were applied by their approver
    later, under the approver's request: rollback does not undo them, so the
    importer keeps tracking them. (Creates are written during the apply,
    so they are rolled back.)
    """
    return run.changes.filter(outcome=OutcomeChoices.APPLIED, change_request_id__isnull=False) \
        .exclude(action=ActionChoices.CREATE)


def restore_records(run):
    """The importer's ManagedObject rows as they were before the apply."""
    kept = set(approved_later(run).values_list('pk', flat=True))
    rows = list(run.changes.exclude(outcome=OutcomeChoices.NONE).exclude(pk__in=kept))
    for change in rows:
        before = change.managed_before
        ManagedObject.objects.filter(binding_id=run.binding_id, key=change.key).delete()
        if before:
            ManagedObject.objects.create(
                binding_id=run.binding_id, key=change.key, object_type_id=before['object_type'],
                object_id=before['object_id'], fields=before['fields'],
                confirmed=before.get('confirmed', True),
                first_run_id=before.get('first_run'), last_run_id=before.get('last_run'),
            )
    PlannedChange.objects.filter(run=run, outcome__in=(OutcomeChoices.APPLIED, OutcomeChoices.SUBMITTED)) \
        .exclude(pk__in=kept).update(outcome=OutcomeChoices.ROLLED_BACK)
    return len(kept)
