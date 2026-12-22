from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.files.uploadhandler import MemoryFileUploadHandler, StopUpload
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import NoReverseMatch, reverse
from django.utils.decorators import method_decorator
from django.utils.formats import date_format
from django.utils.timezone import localtime
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.csrf import csrf_exempt, csrf_protect
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.generic import View

from netbox.object_actions import AddObject, BulkDelete, BulkExport, DeleteObject, EditObject
from netbox.views import generic
from utilities.forms import restrict_form_fields
from utilities.request import safe_for_redirect
from utilities.views import ConditionalLoginRequiredMixin, ViewTab, register_model_view

from . import compare, dependencies, filtersets, forms, jobs, planner, services, tables
from .applier import may, require
from .jobs import active_job
from .mappers import MapperError
from .models import ActionChoices, DecisionChoices, FortiGateBinding, ImportRun, PlannedChange, RunStatusChoices
from .parser import ParseError
from .parser.files import ConfigFileError, PasswordRequired, UnsupportedEncryption
from .settings import get_number, max_upload_bytes

#
# FortiGates (bindings)
#

@register_model_view(FortiGateBinding, 'list', path='', detail=False)
class FortiGateBindingListView(generic.ObjectListView):
    queryset = FortiGateBinding.objects.select_related('device', 'virtual_chassis')
    table = tables.FortiGateBindingTable
    filterset = filtersets.FortiGateBindingFilterSet
    filterset_form = forms.FortiGateBindingFilterForm
    actions = (AddObject, BulkExport, BulkDelete)


@register_model_view(FortiGateBinding)
class FortiGateBindingView(generic.ObjectView):
    queryset = FortiGateBinding.objects.select_related('device', 'virtual_chassis', 'asn_rir')
    actions = (EditObject, DeleteObject)

    def get_extra_context(self, request, instance):
        runs = tables.ImportRunTable(instance.runs.restrict(request.user, 'view')
                                     .select_related('created_by', 'applied_by').defer('data')[:20])
        runs.configure(request)
        managed = instance.managed_objects.values('object_type__app_label', 'object_type__model')
        counts = {}
        for row in managed:
            label = f'{row["object_type__app_label"]}.{row["object_type__model"]}'
            counts[label] = counts.get(label, 0) + 1
        return {
            'runs_table': runs,
            'managed_counts': sorted(counts.items()),
            'managed_total': sum(counts.values()),
            'options': planner.run_options(instance),
        }


@register_model_view(FortiGateBinding, 'add', detail=False)
@register_model_view(FortiGateBinding, 'edit')
class FortiGateBindingEditView(generic.ObjectEditView):
    queryset = FortiGateBinding.objects.all()
    form = forms.FortiGateBindingForm


@register_model_view(FortiGateBinding, 'delete')
class FortiGateBindingDeleteView(generic.ObjectDeleteView):
    queryset = FortiGateBinding.objects.all()


@register_model_view(FortiGateBinding, 'bulk_delete', path='delete', detail=False)
class FortiGateBindingBulkDeleteView(generic.BulkDeleteView):
    queryset = FortiGateBinding.objects.all()
    filterset = filtersets.FortiGateBindingFilterSet
    table = tables.FortiGateBindingTable


#
# Upload
#

class InMemoryUploadHandler(MemoryFileUploadHandler):
    """
    Keeps every upload in memory, whatever its size, up to the plugin's
    max_upload_mb. Django would otherwise write big uploads to a temporary
    file, and the configuration must never touch the disk.
    """

    def handle_raw_input(self, input_data, META, content_length, boundary, encoding=None):
        self.activated = True

    def receive_data_chunk(self, raw_data, start):
        # The views check the size first (too_large()); this stops a request
        # that does not tell its real size.
        if start + len(raw_data) > max_upload_bytes():
            raise StopUpload(connection_reset=True)
        return super().receive_data_chunk(raw_data, start)


def too_large(request):
    """The message for an upload over max_upload_mb, read from the request's headers, or None."""
    try:
        size = int(request.META.get('CONTENT_LENGTH') or 0)
    except ValueError:
        return None
    if size <= max_upload_bytes():
        return None
    return _('The file is larger than {limit} MB.').format(limit=get_number('max_upload_mb'))


def _wants_json(request):
    return request.headers.get('x-requested-with') == 'fetch' or 'application/json' in request.headers.get('accept', '')


@method_decorator(csrf_exempt, name='dispatch')
class ImportRunUploadView(ConditionalLoginRequiredMixin, View):
    """
    Drag & drop or choose a file. The page posts it with fetch(); when the
    file turns out to be an encrypted backup, the page asks for the password
    and posts the same file again with it. Nothing is kept between the two.
    """
    template_name = 'netbox_fortigate_importer/upload.html'

    def get(self, request):
        if not request.user.has_perm('netbox_fortigate_importer.add_importrun'):
            raise PermissionDenied
        return render(request, self.template_name, {
            'form': forms.UploadForm(), 'max_upload_mb': get_number('max_upload_mb'),
        })

    @method_decorator(sensitive_post_parameters('password'))
    def post(self, request):
        # Replace the upload handlers before anything reads the body (CSRF
        # included, hence csrf_exempt here and csrf_protect inside).
        request.upload_handlers = [InMemoryUploadHandler(request)]
        # Before the body is read too, so nothing of a huge file is.
        error = too_large(request)
        if error:
            return self.failed(request, error, status=413)
        return csrf_protect(self._post)(request)

    @method_decorator(sensitive_variables())
    def _post(self, request):
        if not request.user.has_perm('netbox_fortigate_importer.add_importrun'):
            raise PermissionDenied
        form = forms.UploadForm(request.POST, request.FILES)
        error, password_required = None, False
        if form.is_valid():
            upload = form.cleaned_data['file']
            password = form.cleaned_data.get('password') or None
            try:
                run = services.ingest(upload.read(), upload.name, request.user, password)
            except PasswordRequired:
                password_required = True
                if not password:
                    error = _('This backup is encrypted. Enter the password that was used to save it.')
            except UnsupportedEncryption as exc:
                # Another password won't help: don't ask for one again.
                error = str(exc)
            except (ConfigFileError, ParseError) as exc:
                error = str(exc)
                password_required = bool(password)
            else:
                url = self._next(request, run)
                if _wants_json(request):
                    return JsonResponse({'redirect': url})
                return redirect(url)
            finally:
                upload.close()
        else:
            error = '; '.join(' '.join(v) for v in form.errors.values())
        return self.failed(request, error, password_required)

    def failed(self, request, error, password_required=False, status=400):
        if _wants_json(request):
            return JsonResponse({'error': error, 'password_required': password_required}, status=status)
        return render(request, self.template_name, {
            'form': forms.UploadForm(), 'error': error, 'password_required': password_required,
            'max_upload_mb': get_number('max_upload_mb'),
        }, status=status)

    @staticmethod
    def _next(request, run):
        same = compare.same_as(run, request.user)
        if same is not None:
            messages.warning(request, same_file_text(same))
        if run.binding_id is None:
            return reverse('plugins:netbox_fortigate_importer:importrun_bind', args=[run.pk])
        try:
            planner.plan(run)
        except (planner.PlanError, MapperError) as exc:
            messages.error(request, str(exc))
        return run.get_absolute_url()


def same_file_text(same):
    return _(
        'This is the same configuration as import #{pk} ({status}, {when}). The firewall has not changed. '
        'The plan shows only what changed in NetBox since then.'
    ).format(
        pk=same.pk, status=same.get_status_display(),
        when=date_format(localtime(same.created), 'SHORT_DATETIME_FORMAT'),
    )


#
# Import runs
#

@register_model_view(ImportRun, 'list', path='', detail=False)
class ImportRunListView(generic.ObjectListView):
    queryset = ImportRun.objects.select_related('binding', 'created_by', 'applied_by').defer('data')
    table = tables.ImportRunTable
    filterset = filtersets.ImportRunFilterSet
    filterset_form = forms.ImportRunFilterForm
    actions = (BulkExport, BulkDelete)


@register_model_view(ImportRun)
class ImportRunView(generic.ObjectView):
    queryset = ImportRun.objects.select_related('binding', 'binding__device', 'created_by', 'applied_by')
    template_name = 'netbox_fortigate_importer/importrun.html'
    actions = (DeleteObject,)

    def get_extra_context(self, request, instance):
        changes = instance.changes.select_related('object_type').prefetch_related('object')
        filterset = filtersets.PlannedChangeFilterSet(request.GET, queryset=changes)
        queryset = filterset.qs if filterset.is_valid() else changes
        if 'changed' not in request.GET:
            queryset = queryset.exclude(action=ActionChoices.NOOP)
        job = active_job(instance)
        can_decide = instance.status == RunStatusChoices.PLANNED and \
            request.user.has_perm('netbox_fortigate_importer.change_plannedchange')
        table = tables.PlannedChangeTable(queryset, dry_run=instance.dry_run)
        if can_decide:
            # Checkboxes, so single changes can be approved or skipped.
            table.columns.show('pk')
        table.configure(request)
        if not (instance.dry_run or {}).get('items'):
            table.columns.hide('dry_run')
        summary = instance.summary or {}
        return {
            'changes_table': table,
            'summary': summary,
            'action_counts': [(value, label, color, summary.get('actions', {}).get(value, 0))
                              for value, label, color in ActionChoices.CHOICES],
            'active_job': job,
            'no_worker': NO_WORKER if job and job.status == 'pending' and jobs.workers_running() is False else '',
            'can_apply': instance.can_apply and may(request.user, instance, 'apply'),
            'can_rollback': instance.can_rollback and may(request.user, instance, 'rollback'),
            'can_decide': can_decide,
            'sections': sorted({c for c in instance.changes.values_list('section', flat=True)}),
            'dry_run': instance.dry_run or {},
            'same_as': compare.same_as(instance, request.user),
        }


@register_model_view(ImportRun, 'firewall_changes', path='firewall-changes')
class ImportRunFirewallChangesView(generic.ObjectView):
    """What changed on the firewall itself since an earlier import of it."""
    queryset = ImportRun.objects.select_related('binding')
    template_name = 'netbox_fortigate_importer/importrun_firewall_changes.html'
    actions = ()  # Nothing to edit or delete on this tab.
    tab = ViewTab(label=gettext_lazy('Firewall Changes'), visible=lambda run: run.binding_id is not None, weight=500)

    def get_extra_context(self, request, instance):
        runs = ImportRun.objects.restrict(request.user, 'view').filter(binding_id=instance.binding_id) \
            .exclude(pk=instance.pk).exclude(status=RunStatusChoices.DISCARDED).defer('data')
        against = None
        if request.GET.get('against', '').isdecimal():
            against = runs.filter(pk=request.GET['against']).first()
        if against is None:
            previous = compare.previous_run(instance)
            against = runs.filter(pk=previous.pk).first() if previous else None
        sections = []
        if against is not None:
            old = ImportRun.objects.values_list('data', flat=True).get(pk=against.pk)
            if against.pk > instance.pk:
                sections = compare.compare(instance.data, old)
            else:
                sections = compare.compare(old, instance.data)
        return {
            'against': against,
            'choices': runs.order_by('-pk')[:50],
            'sections': sections,
            'counts': compare.counts(sections),
        }


@register_model_view(ImportRun, 'delete')
class ImportRunDeleteView(generic.ObjectDeleteView):
    queryset = ImportRun.objects.all()


@register_model_view(ImportRun, 'bulk_delete', path='delete', detail=False)
class ImportRunBulkDeleteView(generic.BulkDeleteView):
    queryset = ImportRun.objects.all()
    filterset = filtersets.ImportRunFilterSet
    table = tables.ImportRunTable


class _RunActionView(ConditionalLoginRequiredMixin, View):
    #: A permission on another model the action needs.
    permission = None
    #: What the user must be allowed to do with this run: change, apply, rollback.
    run_permission = None

    def get_run(self, request, pk):
        run = get_object_or_404(ImportRun.objects.restrict(request.user, 'view'), pk=pk)
        if self.permission and not request.user.has_perm(self.permission):
            raise PermissionDenied
        if self.run_permission and not may(request.user, run, self.run_permission):
            raise PermissionDenied
        return run


@register_model_view(ImportRun, 'bind')
class ImportRunBindView(_RunActionView):
    """Choose the NetBox device a configuration belongs to."""
    permission = 'netbox_fortigate_importer.add_fortigatebinding'
    template_name = 'netbox_fortigate_importer/importrun_bind.html'

    def get(self, request, pk):
        run = self.get_run(request, pk)
        if run.binding_id is not None:
            return self.already_linked(request, run)
        candidates = services.candidate_devices(run.info, request.user)
        initial = {'name': run.info.get('hostname')}
        if candidates:
            initial['device'] = candidates[0]
        return self.render(request, run, self.form(request, initial=initial), candidates)

    @staticmethod
    def form(request, *args, **kwargs):
        """The form, offering only devices, sites, ... the user may see."""
        form = forms.BindForm(*args, **kwargs)
        restrict_form_fields(form, request.user)
        return form

    @staticmethod
    def already_linked(request, run):
        # Moving a planned or applied run to another FortiGate would leave
        # its plan, records and rollback pointing at the wrong one.
        messages.error(request, _('This import is already linked to a FortiGate.'))
        return redirect(run.get_absolute_url())

    def post(self, request, pk):
        run = self.get_run(request, pk)
        if run.binding_id is not None:
            return self.already_linked(request, run)
        form = self.form(request, request.POST)
        if not form.is_valid():
            return self.render(request, run, form, services.candidate_devices(run.info, request.user))
        data = form.cleaned_data
        try:
            with transaction.atomic():
                if data['mode'] == form.MODE_EXISTING:
                    binding = services.bind(run, data['device'])
                    if binding.replaced_serial:
                        messages.warning(request, _(
                            'This device was FortiGate {old}, but this configuration is from {new}. If the '
                            'firewall was not replaced, discard this import and select another device.'
                        ).format(old=binding.replaced_serial, new=binding.serial))
                else:
                    services.bind_new_device(run, data['site'], data['role'], data.get('device_type'),
                                             data.get('name'))
                require(request.user, run.binding, 'add')
        except Exception as exc:  # noqa: BLE001 - shown on the form
            form.add_error(None, str(getattr(exc, 'messages', [exc])[0]))
            return self.render(request, run, form, services.candidate_devices(run.info, request.user))
        try:
            planner.plan(run)
        except (planner.PlanError, MapperError) as exc:
            messages.error(request, str(exc))
        return redirect(run.get_absolute_url())

    def render(self, request, run, form, candidates):
        return render(request, self.template_name, {'object': run, 'form': form, 'candidates': candidates})


@register_model_view(ImportRun, 'plan')
class ImportRunPlanView(_RunActionView):
    run_permission = 'change'

    def post(self, request, pk):
        run = self.get_run(request, pk)
        try:
            planner.plan(run)
            messages.success(request, _('The plan was updated with the current NetBox data.'))
        except (planner.PlanError, MapperError) as exc:
            messages.error(request, str(exc))
        return redirect(run.get_absolute_url())


@register_model_view(ImportRun, 'job_status', path='job-status')
class ImportRunJobStatusView(_RunActionView):
    """Whether a job of the run is still queued or running: the run page polls it."""

    def get(self, request, pk):
        run = self.get_run(request, pk)
        job = active_job(run)
        return JsonResponse({
            'active': job is not None,
            'status': job.status if job else None,
            'run_status': run.status,
        })


NO_WORKER = gettext_lazy(
    'The NetBox background worker is not running, so the job is waiting. Start the worker to run the job. '
    'For netbox-docker, use the command docker compose up -d netbox-worker.'
)


class _JobView(_RunActionView):
    action = None
    message = ''

    def allowed(self, run):
        return run.can_apply

    def post(self, request, pk):
        run = self.get_run(request, pk)
        if active_job(run):
            messages.warning(request, _('A job for this import is already waiting or running.'))
        elif not self.allowed(run):
            messages.error(request, _('This is not possible while the import has the status "{status}".').format(
                status=run.get_status_display()))
        else:
            try:
                jobs.enqueue(run, request.user, self.action)
            except jobs.QueueError as exc:
                messages.error(request, str(exc))
            else:
                messages.info(request, self.message)
                if jobs.workers_running() is False:
                    messages.warning(request, NO_WORKER)
        return redirect(run.get_absolute_url())


@register_model_view(ImportRun, 'dryrun', path='dry-run')
class ImportRunDryRunView(_JobView):
    run_permission = 'apply'
    action = 'dry-run'
    message = gettext_lazy('The dry run was started. No changes will be saved.')


@register_model_view(ImportRun, 'apply')
class ImportRunApplyView(_JobView):
    run_permission = 'apply'
    action = 'apply'
    message = gettext_lazy('The import is being applied.')


@register_model_view(ImportRun, 'rollback')
class ImportRunRollbackView(_JobView):
    run_permission = 'rollback'
    action = 'rollback'
    message = gettext_lazy('The rollback was started.')

    def allowed(self, run):
        return run.can_rollback


@register_model_view(ImportRun, 'discard')
class ImportRunDiscardView(_RunActionView):
    run_permission = 'change'

    def post(self, request, pk):
        run = self.get_run(request, pk)
        if jobs.busy(run):
            messages.error(request, _('A job for this import is waiting or running.'))
        elif run.status in (RunStatusChoices.PARSED, RunStatusChoices.PLANNED):
            run.status = RunStatusChoices.DISCARDED
            run.save(update_fields=['status'])
            messages.info(request, _('The import was discarded. NetBox was not changed.'))
        return redirect(run.get_absolute_url())


@register_model_view(ImportRun, 'decide')
class ImportRunDecideView(_RunActionView):
    """Set the decision of selected (or all filtered) planned changes."""
    permission = 'netbox_fortigate_importer.change_plannedchange'

    def post(self, request, pk):
        run = self.get_run(request, pk)
        if run.status != RunStatusChoices.PLANNED or jobs.busy(run):
            messages.error(request, _('You can only change decisions when the import is ready for review and '
                                      'no job for it is waiting or running.'))
            return redirect(run.get_absolute_url())
        decision = request.POST.get('decision')
        labels = {value: label for value, label, *_ in DecisionChoices.CHOICES}
        if decision not in labels:
            messages.error(request, _('Unknown decision.'))
            return redirect(run.get_absolute_url())
        editable = run.changes.restrict(request.user, 'change')
        changes = editable.exclude(action=ActionChoices.NOOP)
        if request.POST.get('scope') == 'filtered':
            # The list's filters come back prefixed, apart from the form's own fields.
            from django.http import QueryDict

            query = QueryDict(mutable=True)
            for key in request.POST:
                if key.startswith('f_'):
                    query.setlist(key[2:], request.POST.getlist(key))
            changes = filtersets.PlannedChangeFilterSet(query, queryset=changes).qs
        else:
            changes = changes.filter(pk__in=[pk for pk in request.POST.getlist('pk') if pk.isdecimal()])
        if decision == DecisionChoices.KEEP_NETBOX:
            changes = changes.filter(action=ActionChoices.CONFLICT)
        return_url = request.POST.get('return_url')
        if not return_url or not safe_for_redirect(return_url):
            return_url = run.get_absolute_url()
        selected = list(changes.values_list('pk', flat=True))
        if decision == DecisionChoices.APPROVED:
            # Approving a change whose prerequisites stay unapproved would
            # only get it skipped at apply time: ask first.
            missing = dependencies.missing_for(run, selected)
            choice = request.POST.get('dependencies')
            if missing and choice not in ('include', 'only'):
                return render(request, 'netbox_fortigate_importer/importrun_dependencies.html', {
                    'object': run, 'selected': run.changes.filter(pk__in=selected), 'missing': missing,
                    'selected_pks': selected, 'return_url': return_url,
                })
            if missing and choice == 'include':
                selected += [row.pk for row in missing]
                changes = editable.filter(pk__in=selected)
        with transaction.atomic():
            # Waits for an apply that holds the run, then sees its job.
            locked = ImportRun.objects.select_for_update().get(pk=run.pk)
            if locked.status != RunStatusChoices.PLANNED or jobs.busy(locked):
                messages.error(request, _('The import was changed by another action. Your decision was not '
                                          'saved.'))
                return redirect(run.get_absolute_url())
            count = changes.update(decision=decision, decided_by=request.user)
            if count:
                # The last dry run was for other decisions.
                ImportRun.objects.filter(pk=run.pk).update(dry_run={})
        messages.success(request, _('Changes set to "{decision}": {count}.').format(
            count=count, decision=labels[decision]))
        if decision in (DecisionChoices.SKIPPED, DecisionChoices.PENDING):
            affected = dependencies.dependents_of(run, selected)
            if affected:
                names = ', '.join(row.label for row in affected[:5]) + (' …' if len(affected) > 5 else '')
                messages.warning(request, _(
                    '{count} approved changes require these changes, so they are also skipped unless you '
                    'approve these changes again: {names}').format(count=len(affected), names=names))
        return redirect(return_url)


#
# Planned changes
#

@register_model_view(PlannedChange)
class PlannedChangeView(generic.ObjectView):
    queryset = PlannedChange.objects.select_related('run', 'run__binding', 'object_type', 'decided_by')
    template_name = 'netbox_fortigate_importer/plannedchange.html'
    actions = ()

    def get_extra_context(self, request, instance):
        return {
            'can_decide': instance.run.status == RunStatusChoices.PLANNED and instance.writes and
            may(request.user, instance, 'change'),
            'decisions': [(value, label) for value, label, *_ in DecisionChoices.CHOICES
                          if value != DecisionChoices.KEEP_NETBOX or instance.action == ActionChoices.CONFLICT],
            'dry_run': (instance.run.dry_run or {}).get('items', {}).get(instance.key),
            'needs': self.needs(instance),
            'change_request_url': change_request_url(instance.change_request_id),
        }

    @staticmethod
    def needs(instance):
        keys = instance.depends_on or []
        rows = {row.key: row for row in instance.run.changes.filter(key__in=keys)}
        return [(key, rows.get(key)) for key in keys]


def change_request_url(pk):
    if not pk:
        return None
    try:
        return reverse('plugins:netbox_change_approval:changerequest', args=[pk])
    except NoReverseMatch:
        return None

