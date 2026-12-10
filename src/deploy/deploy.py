import argparse
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shlex
import socket
import subprocess
from tempfile import TemporaryDirectory

from shared.config import config_path, load_config


SOURCE = Path(__file__).resolve().parents[1]
DEPLOY = SOURCE.parent / 'deploy'
BUNDLED = SOURCE.parent / 'config' / 'config.toml'


def render(template, values):
    if len(PurePosixPath(template).parts) > 2 or '\\' in template:
        raise ValueError(template)
    return re.sub(r'@([A-Z_]+)@', lambda match: str(values[match[1]]),
                  (DEPLOY / template).read_text(encoding='utf-8'))


def unit_value(value):
    return str(value).replace('%', '%%')


def unit_word(value):
    value = unit_value(value)
    return json.dumps(value, ensure_ascii=False) if re.search(r"[\s'\"\\]", value) else value


def unit_settings(config, role, installed_config):
    paths = config['paths']
    deploy = config['deployment']
    runtime = PurePosixPath(paths['runtime'])
    cdn_credentials = config['cdn']['credentials']
    values = {
        'APP': unit_value(paths['app']),
        'CONFIG_ARGS': f' --config {unit_word(installed_config)}' if installed_config is not None else '',
        'STATE': unit_word(paths['state']), 'LOCAL_SPOOL': unit_word(paths['local_spool']),
        'RUNTIME_DIRECTORY': unit_word(runtime.relative_to('/run')),
        'COLLECT_LOCK': unit_word(runtime / deploy['collect_lock']),
        'PYTHON': unit_word(deploy['python']), 'FLOCK': unit_word(':' + deploy['flock']),
        'PYTHON_EXEC': unit_word(':' + deploy['python']),
        'COLLECTOR_USER': deploy['collector_user'], 'LOG_GROUP': deploy['log_group'],
        'CDN_CREDENTIALS': unit_value(cdn_credentials),
        'CDN_CREDENTIAL': unit_value('qcloud.json:' + cdn_credentials),
    }
    for name, schedule in deploy['timers'].items():
        values[f'{name.upper()}_TIMER'] = '\n'.join(f'{directive}={value}' for directive, value in schedule.items())
    for name, timeout in deploy['service_timeouts'].items():
        values[f'{name.upper()}_TIMEOUT'] = timeout
    if 'receiver_user' in deploy['roles'][role]:
        receiver = config['receiver'][role]
        values.update(ROLE=role, RECEIVER_USER=deploy['roles'][role]['receiver_user'],
                      RECEIVER_CREDENTIAL=unit_value('signer.json:' + receiver['credentials']),
                      RECEIVER_SPOOL=unit_word(paths[receiver['spool_key']]),
                      RECEIVER_MEMORY_MAX=config['receiver']['limits']['memory_max'])
    return values


def nginx_settings(config, role):
    deploy = config['deployment']
    nginx = deploy['nginx']
    values = {f'NGINX_{name.upper()}': value for name, value in nginx.items()}
    values.update(ROTATE_LOG_GLOB=json.dumps(config['paths']['nginx_logs'].rstrip('/') + '/*.log'),
                  ROTATE_FREQUENCY=nginx['logrotate_frequency'], ROTATE_COUNT=nginx['logrotate_count'],
                  ROTATE_OWNER=nginx['log_owner'], ROTATE_GROUP=deploy['log_group'],
                  ROTATE_PREROTATE=shlex.quote(nginx['logrotate_prerotate']))
    edge_node = config['archive']['edge_node']
    for field in ('include', 'certificate', 'certificate_key'):
        value = nginx.get(f'{edge_node}_{field}', nginx[f'edge_{field}'])
        values[f'NGINX_EDGE_{field.upper()}'] = json.dumps(value, ensure_ascii=False)
    if 'receiver_user' in deploy['roles'][role]:
        receiver = config['receiver'][role]
        limits = config['receiver']['limits']
        smoke = config['smoke'][role]
        address = ipaddress.ip_address(receiver['host'])
        upstream = f'[{address}]' if address.version == 6 else str(address)
        values.update(NGINX_HTTPS_PORT=smoke['port'], NGINX_HTTPS_HOST=smoke['host'],
                      NGINX_HTTPS_ADDRESS=smoke['address'], NGINX_RECEIVER_PATH=receiver['path'],
                      NGINX_BODY_SIZE=limits['max_compressed_bytes'],
                      NGINX_BODY_TIMEOUT=f"{limits['request_timeout_seconds']}s",
                      NGINX_UPSTREAM=f"{upstream}:{receiver['port']}")
    return values


def public_key(path):
    with path.open(encoding='ascii') as f:
        parts = f.readline().split()
    if len(parts) < 2 or parts[0] != 'ssh-ed25519' or not re.fullmatch(r'[A-Za-z0-9+/=]+', parts[1]):
        raise ValueError
    return ' '.join(parts[:2])


def export_restriction(config, role, installed_config):
    app = shlex.quote(config['paths']['app'])
    config_args = ('--config', str(installed_config)) if installed_config is not None else ()
    command = shlex.join((config['deployment']['python'], '-m', 'server.collector', *config_args, 'export', role))
    forced = f'cd {app} && exec {command}'.replace('\\', '\\\\').replace('"', '\\"')
    address = ipaddress.ip_address(config['nodes'][config['archive']['local_node']]['address'])
    return f'restrict,from="{address}",command="{forced}"'


class Install:
    def __init__(self, dry_run):
        self.dry_run = dry_run

    def run(self, *command):
        if self.dry_run:
            print(shlex.join(str(arg) for arg in command))
        else:
            subprocess.run(command, check=True)

    def directory(self, path, mode, user='root', group='root'):
        self.run('install', '-d', '-o', user, '-g', group, '-m', mode, path)

    def file(self, source, target, mode='0644', user='root', group='root'):
        self.run('install', '-D', '-o', user, '-g', group, '-m', mode, source, target)

    def rendered(self, template, content, target, mode='0644'):
        if self.dry_run:
            print(f'{template} -> {target} ({mode})')
            print(content, end='' if content.endswith('\n') else '\n')
        else:
            with TemporaryDirectory() as work:
                source = Path(work) / 'rendered'
                source.write_text(content, encoding='utf-8')
                self.file(source, target, mode)

    def account(self, user, home, shell):
        if self.dry_run or subprocess.run(('id', user), stdout=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL).returncode != 0:
            self.run('useradd', '--system', '--user-group', '--home-dir', home, '--shell', shell, user)

    def credentials(self, path, feeds):
        if self.dry_run:
            print(f'{path} (0600; create if absent)')
        else:
            path = Path(path)
            if not os.path.lexists(path):
                with TemporaryDirectory(dir=path.parent) as work:
                    staged = Path(work) / path.name
                    staged.write_text(json.dumps({feed: secrets.token_hex(16) for feed in feeds}) + '\n',
                                      encoding='utf-8')
                    try:
                        os.link(staged, path)
                    except FileExistsError:
                        pass
            path.chmod(0o600)


def _deployment_node(config, role, node):
    roles = config['deployment']['roles']
    if role == 'collector':
        candidates = [config['archive']['local_node']]
    elif role == 'edge-receiver':
        candidates = [config['archive']['edge_node']]
    else:
        candidates = [name for name, settings in roles.items()
                      if settings['export'] and not settings['collector'] and 'receiver_user' not in settings]
    if node is not None:
        candidates = [name for name in candidates if name == node]
    if len(candidates) != 1 or candidates[0] not in roles or candidates[0] not in config['nodes']:
        raise ValueError(f'Role {role} requires a configured node key; pass --node <key> to select one.')
    return candidates[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('role', choices=('collector', 'edge-receiver', 'exporter'))
    parser.add_argument('public_key', metavar='COLLECTOR_PUBLIC_KEY', nargs='?', type=Path)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--dry-run', '--plan', action='store_true')
    parser.add_argument('--known-hosts', type=Path)
    parser.add_argument('--node')
    args = parser.parse_intermixed_args()
    selected = args.config.resolve() if args.config is not None else config_path()
    config = load_config(selected)
    try:
        node = _deployment_node(config, args.role, args.node)
    except ValueError as err:
        parser.error(str(err))
    paths = {key: PurePosixPath(value) for key, value in config['paths'].items()}
    deploy = config['deployment']
    role = deploy['roles'][node]
    ssh = config['ssh']
    expected = config['nodes'][node]['hostname']
    if args.dry_run:
        print(f'{args.role}: {expected}')
    elif socket.gethostname().partition('.')[0].lower() != expected.lower():
        parser.error(f'{args.role} requires host {expected}')
    if role['collector'] and not args.dry_run:
        subprocess.run([deploy['python'], '-c', 'import zstandard'], check=True)
    if args.known_hosts and not role['collector']:
        parser.error('--known-hosts requires a collector role')
    if args.known_hosts and not args.known_hosts.is_file():
        parser.error('cannot read SSH host keys')
    key = None
    if role['export']:
        if args.public_key:
            try:
                key = public_key(args.public_key)
            except (OSError, ValueError):
                parser.error('Invalid Ed25519 collector public key.')
        elif not args.dry_run:
            parser.error('A collector public-key file is required.')
    elif args.public_key:
        parser.error('the collector role does not take a public key')

    app, state = paths['app'], paths['state']
    bundled_target = app / 'config' / 'config.toml'
    site = selected != BUNDLED or args.config is not None or bool(os.getenv('LOGNEKO_CONFIG'))
    installed_config = paths['config_dir'] / 'config.toml' if site else None
    unit_values = unit_settings(config, node, installed_config)
    nginx_values = nginx_settings(config, node)
    nginx = deploy['nginx']
    templates = [(f'systemd/{name}', paths['units'] / name, unit_values) for name in role['units']]
    templates.extend((f'nginx/{name}', PurePosixPath(target), nginx_values) for name, target in role['nginx'].items())
    templates.append(('nginx/nginx.logrotate', PurePosixPath(nginx['logrotate']), nginx_values))
    rendered = [(name, target, render(name, values)) for name, target, values in templates]
    if role['export']:
        restriction = export_restriction(config, node, installed_config)
    if role['collector']:
        config_args = f' --config {shlex.quote(str(installed_config))}' if site else ''
        launcher = render('logneko', {'APP': shlex.quote(str(app)),
                                     'PYTHON': shlex.quote(deploy['python']),
                                     'CONFIG_ARGS': config_args})

    install = Install(args.dry_run)
    if not args.dry_run:
        os.umask(0o077)
    install.directory(app, '0755')
    install.directory(paths['config_dir'], '0711')
    packages = ('shared', 'server', 'client') if role['collector'] else ('shared', 'server')
    for package in packages:
        install.directory(app / package, '0755')
        for source in sorted((SOURCE / package).glob('*.py')):
            install.file(source, app / package / source.name)
        if package == 'shared':
            install.file(SOURCE / 'shared' / 'public_suffix_list.dat', app / 'shared' / 'public_suffix_list.dat')
    install.directory(bundled_target.parent, '0755')
    install.file(BUNDLED, bundled_target)
    if site:
        if selected.resolve() != Path(installed_config).resolve():
            install.file(selected, installed_config)
        else:
            install.run('chown', 'root:root', installed_config)
            install.run('chmod', '0644', installed_config)
    install.file(DEPLOY / 'nginx' / 'logneko-log-format.conf', nginx['log_format'])

    collector = deploy['collector_user']
    shell = deploy['account_shell']
    if role['collector']:
        install.account(collector, state, shell)
        install.directory(state, '0700', collector, collector)
        identity = state / ssh['collector_key']
        if args.dry_run or not os.path.lexists(identity):
            install.run('runuser', '-u', collector, '--', 'ssh-keygen', '-q', '-t', 'ed25519',
                        '-N', '', '-C', ssh['collector_key_comment'], '-f', identity)
        if args.known_hosts:
            install.file(args.known_hosts, state / ssh['known_hosts'], '0600', collector, collector)
        install.rendered('logneko', launcher, app / 'logneko', '0755')
        install.run('mkdir', '-p', '-m', '0755', paths['launcher'].parent)
        install.run('ln', '-sfn', app / 'logneko', paths['launcher'])
    if role['export']:
        user, home = ssh['export_user'], paths['export_home']
        install.account(user, home, shell)
        install.run('usermod', '-aG', deploy['log_group'], user)
        install.directory(home, '0755')
        install.directory(home / '.ssh', '0755')
        contents = f'{restriction} {key}\n' if key else f'{restriction}\n'
        install.rendered('COLLECTOR_PUBLIC_KEY', contents, home / '.ssh' / 'authorized_keys')
    if 'receiver_user' in role:
        profile = config['receiver'][node]
        receiver = role['receiver_user']
        spool = paths[profile['spool_key']]
        install.account(receiver, state if role['export'] else spool, shell)
        if role['export']:
            install.run('usermod', '-aG', receiver, ssh['export_user'])
            install.directory(state, '0750', 'root', receiver)
        install.directory(spool, '2770', receiver, receiver if role['export'] else collector)
        install.credentials(profile['credentials'], profile['feeds'])
    for name, target, content in rendered:
        install.rendered(name, content, target)
    if role['enable_units']:
        install.run('systemctl', 'daemon-reload')
        install.run('systemctl', 'enable', '--now', *role['enable_units'])


if __name__ == '__main__':
    main()
