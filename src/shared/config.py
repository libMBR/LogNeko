from functools import cache
import os
from pathlib import Path
import tomllib


_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
_BUNDLED = _PACKAGE_ROOT / 'config' / 'config.toml'
if not _BUNDLED.is_file():
    _BUNDLED = _PACKAGE_ROOT.parent / 'config' / 'config.toml'
_active_path = None
_active = None


def _merge(base, override):
    return base | {key: _merge(base[key], value) if isinstance(value, dict) and isinstance(base.get(key), dict)
                   else value for key, value in override.items()}


def config_path():
    if _active_path is not None:
        return _active_path
    explicit = os.environ.get('LOGNEKO_CONFIG')
    if explicit:
        return Path(explicit).resolve()
    installed = Path('/etc/logneko/config.toml')
    return installed if installed.is_file() else _BUNDLED


def _validate(config, defaults, prefix=''):
    for key, reference in defaults.items():
        field = f'{prefix}.{key}' if prefix else key
        value = config[key]
        if type(value) is not type(reference):
            raise ValueError(f'Invalid config value for {field}. Expected {type(reference).__name__}.')
        if isinstance(value, dict):
            _validate(value, reference, field)
        elif isinstance(value, list) and reference:
            if any(type(item) is not type(reference[0]) for item in value):
                raise ValueError(f'Invalid config value for {field}. Expected {type(reference[0]).__name__} entries.')


def _site_defaults(defaults, overrides):
    archive = defaults['archive']
    site = overrides.get('archive', {})
    if not isinstance(site, dict):
        return
    names = {}
    nodes = overrides.get('nodes', {})
    for key in ('local_node', 'edge_node'):
        default = archive[key]
        name = site.get(key, default)
        if not isinstance(name, str) or (name != default and
                                        (not isinstance(nodes, dict) or name not in nodes)):
            raise ValueError(f'Invalid config value for archive.{key}. Expected a configured node.')
        names[default] = name
    if len(set(names.values())) != len(names):
        raise ValueError('Configure distinct collector and edge receiver nodes.')
    roles = defaults['deployment']['roles']
    site_deployment = overrides.get('deployment', {})
    site_roles = site_deployment.get('roles', {}) if isinstance(site_deployment, dict) else {}
    if ('origin' in names.values() or (isinstance(site_roles, dict) and 'origin' not in site_roles
            and any(name not in names.values() and isinstance(role, dict) and role.get('export')
                    and not role.get('collector') and 'receiver_user' not in role
                    for name, role in site_roles.items()))):
        defaults['nodes'].pop('origin')
        roles.pop('origin')
    for table in (defaults['nodes'], defaults['receiver'], defaults['smoke'], roles):
        remapped = {names.get(key, key): value for key, value in table.items()}
        table.clear()
        table.update(remapped)
    for table, field in ((defaults['receiver'], 'profile'), (defaults['smoke'], 'profile'),
                         (defaults['cloud_delivery'], 'receiver_profile')):
        table[field] = names[table[field]]


def load_config(path=None):
    with _BUNDLED.open('rb') as source:
        defaults = tomllib.load(source)
    selected = Path(path).resolve() if path is not None else config_path()
    if selected != _BUNDLED:
        with selected.open('rb') as source:
            overrides = tomllib.load(source)
        _site_defaults(defaults, overrides)
        config = _merge(defaults, overrides)
    else:
        config = defaults
    _validate(config, defaults)
    positive = [('archive', 'retention_days'), ('client', 'days'), ('cdn', 'days'),
                ('cdn', 'settle_hours'), ('cdn', 'network_timeout'), ('cdn', 'importer_timeout')]
    positive.extend(('transfer', key) for key in ('first_request_timeout', 'export_timeout', 'receipt_timeout',
                                                  'child_exit_timeout', 'budget_seconds', 'attempts'))
    positive.extend(('ssh', key) for key in ('connect_timeout', 'server_alive_interval', 'server_alive_count_max'))
    limits = config['receiver']['limits']
    for key in ('max_compressed_bytes', 'max_uncompressed_bytes', 'spool_bytes', 'request_timeout_seconds'):
        if limits[key] <= 0:
            raise ValueError(f'Invalid config value for receiver.limits.{key}. Expected a positive integer.')
    for section, key in positive:
        if config[section][key] <= 0:
            raise ValueError(f'Invalid config value for {section}.{key}. Expected a positive integer.')
    for key in ('local_node', 'edge_node'):
        if config['archive'][key] not in config['nodes']:
            raise ValueError(f'Invalid config value for archive.{key}. Expected a configured node.')
    if config['cdn']['days'] > 30:
        raise ValueError('Invalid config value for cdn.days. Expected an integer from 1 to 30.')
    if not 1 <= config['cdn']['block_bytes'] <= 4 * 1024 ** 2:
        raise ValueError('Invalid config value for cdn.block_bytes. Expected 1 through 4194304 bytes.')
    if not 1 <= config['cdn']['zstd_level'] <= 22:
        raise ValueError('Invalid config value for cdn.zstd_level. Expected 1 through 22.')
    for profile, settings in config['receiver'].items():
        if profile in ('profile', 'limits'):
            continue
        port = settings.get('port') if isinstance(settings, dict) else None
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f'Invalid config value for receiver.{profile}.port. Expected a TCP port.')
    return config


def configure(path=None):
    global _active_path, _active
    selected = Path(path).resolve() if path is not None else config_path()
    settings = load_config(selected)
    _active_path, _active = selected, settings
    origin_nodes.cache_clear()
    return _active


def get_config():
    global _active
    if _active is None:
        _active = load_config()
    return _active


@cache
def origin_nodes():
    return {address.lower().strip('[]'): node for node, settings in get_config()['nodes'].items()
            for address in settings['origin_addresses']}
