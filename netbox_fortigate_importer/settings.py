"""
Plugin settings: PLUGINS_CONFIG['netbox_fortigate_importer'], with defaults
from FortiGateImporterConfig.default_settings, and the check that warns about
wrong values.
"""
from django.core.checks import Warning, register

from netbox.plugins.utils import get_plugin_config

PLUGIN = 'netbox_fortigate_importer'

DELETE_ACTIONS = ('delete', 'unmanage', 'deprecate')
#: On/off settings a FortiGate can override in its options.
OPTION_SWITCHES = (
    'auto_approve_creates', 'vrf_per_vdom', 'create_connected_prefixes', 'config_context', 'continue_on_error',
)
#: Whole-number settings and what is used instead of a wrong value.
#: Retention falls back to 0, which deletes nothing.
NUMBERS = {'max_upload_mb': 50, 'job_timeout': 3600, 'run_retention_days': 0}


def get_setting(key):
    return get_plugin_config(PLUGIN, key)


def _is_number(key, value):
    # run_retention_days may be 0; an upload or a job needs more than that.
    lowest = 0 if key == 'run_retention_days' else 1
    return isinstance(value, int) and not isinstance(value, bool) and value >= lowest


def get_number(key):
    """A whole-number setting, or a safe value when it is set wrong."""
    value = get_setting(key)
    return value if _is_number(key, value) else NUMBERS[key]


def max_upload_bytes():
    return get_number('max_upload_mb') * 1024 * 1024


def option_problems(options):
    """What is wrong with import options (plugin settings or a FortiGate's `options`)."""
    if not isinstance(options, dict):
        return ['The options must be a JSON object.']
    problems = [
        f'{key} must be True or False, not {options[key]!r}.'
        for key in OPTION_SWITCHES if key in options and options[key] not in (True, False, None)
    ]
    if 'default_delete_action' in options and options['default_delete_action'] not in DELETE_ACTIONS:
        problems.append(f'default_delete_action must be one of {", ".join(DELETE_ACTIONS)}, '
                        f'not {options["default_delete_action"]!r}.')
    if not isinstance(options.get('import_tag') or '', str):
        problems.append('import_tag must be text.')
    return problems


@register()
def check_settings(app_configs, **kwargs):
    """Runs with manage.py commands such as migrate. No database queries."""
    keys = (*OPTION_SWITCHES, 'default_delete_action', 'import_tag')
    problems = option_problems({key: get_setting(key) for key in keys})
    problems += [f'{key} must be a whole number, not {get_setting(key)!r}. {fallback} is used.'
                 for key, fallback in NUMBERS.items() if not _is_number(key, get_setting(key))]
    if get_setting('journal_entries') not in (True, False):
        problems.append('journal_entries must be True or False.')
    return [Warning(f'{PLUGIN}: {text}', id=f'{PLUGIN}.W001') for text in problems]
