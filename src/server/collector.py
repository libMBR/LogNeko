"""Collects rotated logs and EdgeOne data and provides archive administration commands."""

import argparse
from contextlib import closing
import gzip
import hashlib
import heapq
import io
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

from shared.archive import (MAX_LOG, archive_edgeone, backfill_rankings, database, fsync_dir, ingest, prune,
                            recount_bytes, recount_errors, rename_sources, report)
from shared.config import configure, get_config
from shared.edge_migration import migrate_edge_segments
from shared.nginx_frames import compact_nginx
from shared.qcloud_blocks import compact_qcloud
from shared.qcloud_parts import init_qcloud_parts, migrate_qcloud
from shared.layout import migrate_layout

EDGE_WINDOW = 512
SPOOL_NAME = re.compile(r'([a-z0-9-]{1,40})--([a-f0-9]{64})\.gz')
HASH = re.compile(r'[a-f0-9]{64}')
ROTATED = re.compile(r'access\.log\.(?:1|[0-9]+\.gz)')

def log_files(directory, known):
    for path in sorted(directory.glob('access.log.*')):
        if not ROTATED.fullmatch(path.name):
            continue
        try:
            stream = path.open('rb')
        except FileNotFoundError:
            continue  # logrotate moved the entry after the directory scan
        with stream:
            original = os.fstat(stream.fileno())
            if time.time() - original.st_mtime < get_config()['archive']['rotation_min_age_seconds']:
                continue
            packed = path.suffix == '.gz'
            if packed:
                with gzip.GzipFile(fileobj=stream, mode='rb') as raw:
                    digest = hashlib.file_digest(raw, 'sha256').hexdigest()
                    size = raw.tell()
            else:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                size = original.st_size
            current = os.fstat(stream.fileno())
            if not size or digest in known:
                continue
            if (current.st_size, current.st_mtime_ns) != (original.st_size, original.st_mtime_ns):
                continue
            stream.seek(0)
            if packed:
                yield digest, stream
            else:
                with tempfile.TemporaryFile() as encoded:
                    with gzip.GzipFile(fileobj=encoded, mode='wb', compresslevel=5, mtime=0) as out:
                        while chunk := stream.read(1024 * 1024):
                            out.write(chunk)
                    encoded.seek(0)
                    yield digest, encoded


def _receipt(names):
    # Ordered, unambiguous commitment to the exact files in this SSH session.
    digest = hashlib.sha256(b'\n'.join(name.encode('ascii') for name in names)).hexdigest()
    return f'STORED {digest}\n'.encode('ascii')


def _oldest_spool_files(spool):
    with os.scandir(spool) as entries:
        for entry in entries:
            if SPOOL_NAME.fullmatch(entry.name):
                try:
                    stamp = entry.stat(follow_symlinks=False).st_mtime_ns
                except FileNotFoundError:
                    continue
                yield stamp, entry.name


def export(state, logs, node):
    signal.alarm(get_config()['transfer']['first_request_timeout'])
    request = json.loads(sys.stdin.buffer.readline(256 * 1024))
    mode = request['mode']
    signal.alarm(get_config()['transfer']['export_timeout'] if mode == 'edgeone-transfer' else 0)
    if mode == 'nginx':
        files = ((f'{digest}.gz', data) for digest, data in log_files(logs, set(request['known'])))
    elif mode == 'edgeone-transfer' and node == get_config()['archive']['edge_node']:
        config = get_config()
        default_state = Path(config['paths']['state'])
        spool = Path(config['paths']['receiver_spool']) if state == default_state else state / 'spool'
        names = [name for _, name in heapq.nsmallest(EDGE_WINDOW, _oldest_spool_files(spool))]
        files = ((name, (spool / name).read_bytes()) for name in names)
    else:
        raise ValueError('invalid export request')
    with tarfile.open(fileobj=sys.stdout.buffer, mode='w|') as archive:
        for name, data in files:
            item = tarfile.TarInfo(name)
            if mode == 'nginx':
                item.size = os.fstat(data.fileno()).st_size
                archive.addfile(item, data)
            else:
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
    if mode == 'edgeone-transfer':
        sys.stdout.buffer.flush()
        receipt = _receipt(names)
        if sys.stdin.buffer.readline(len(receipt) + 1) != receipt:
            raise ValueError('missing or incorrect archive receipt; retaining spool')
        for name in names:
            (spool / name).unlink(missing_ok=True)
        if names:
            fsync_dir(spool)
        sys.stdout.buffer.write(b'OK\n')
        sys.stdout.buffer.flush()


def ssh_command(state, node):
    settings = get_config()['ssh']
    address = get_config()['nodes'][node]['address']
    return ['ssh', '-T', '-i', str(state / settings['collector_key']), '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={state / settings["known_hosts"]}',
            '-o', f'ConnectTimeout={settings["connect_timeout"]}', '-o', f'ServerAliveInterval={settings["server_alive_interval"]}',
            '-o', f'ServerAliveCountMax={settings["server_alive_count_max"]}',
            f'{settings["export_user"]}@{address}', 'collect']


def _transfer(db, state, mode, node, command, request):
    edge = mode == 'teo'
    names = []
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            child.stdin.write(request)
            if edge:
                child.stdin.flush()
            else:
                child.stdin.close()
            with tarfile.open(fileobj=child.stdout, mode='r|') as archive:
                for item in archive:
                    if not item.isfile() or item.size <= 0 or (edge and item.size > MAX_LOG):
                        raise ValueError('invalid archive member size or type')
                    if mode == 'nginx' and item.name.endswith('.gz') and HASH.fullmatch(item.name[:-3]):
                        tag, digest = node, item.name[:-3]
                    elif edge and len(names) < EDGE_WINDOW and (match := SPOOL_NAME.fullmatch(item.name)):
                        tag, digest = match.groups()
                    else:
                        raise ValueError('invalid archive member name or window size')
                    with archive.extractfile(item) as stream:
                        ingest(db, state, mode, tag, stream.read() if edge else stream, digest)
                    if edge:
                        names.append(item.name)
            if edge:
                # communicate drains any unread tar padding while sending the receipt.
                tail, _ = child.communicate(_receipt(names), timeout=get_config()['transfer']['receipt_timeout'])
            else:
                child.wait(timeout=get_config()['transfer']['child_exit_timeout'])
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, command)
            if edge and tail.lstrip(b'\0') != b'OK\n':
                raise ConnectionError('Remote exporter did not confirm spool cleanup.')
            return len(names)
        except BaseException:
            child.kill()
            raise


def pull(db, state, mode, node):
    command = ssh_command(state, node)
    if mode == 'nginx':
        known = [row[0] for row in db.execute('SELECT hash FROM batch WHERE source=? AND tag=? ORDER BY stored_day DESC LIMIT 64', (mode, node))]
        _transfer(db, state, mode, node, command, json.dumps({'mode': mode, 'known': known}).encode() + b'\n')
        return
    request = b'{"mode":"edgeone-transfer"}\n'
    policy = get_config()['transfer']
    deadline = time.monotonic() + policy['budget_seconds']
    while True:
        for attempt in range(policy['attempts']):
            try:
                count = _transfer(db, state, mode, node, command, request)
                break
            except (subprocess.TimeoutExpired, subprocess.CalledProcessError, ConnectionError, tarfile.ReadError) as exc:
                if (isinstance(exc, subprocess.CalledProcessError) and exc.returncode != 255
                        or attempt + 1 == policy['attempts'] or time.monotonic() >= deadline):
                    raise
                delay = 2 ** (attempt + 1)
                print(f'{mode}/{node}: transfer interrupted ({exc}); retry in {delay}s', file=sys.stderr, flush=True)
                time.sleep(delay)
        if count:
            print(f'{mode}/{node}: confirmed {count} spool files', flush=True)
        if count < EDGE_WINDOW or time.monotonic() >= deadline:
            return


def drain_local(db, state, spool):
    # Single collector under the timer's flock. Publish is atomic in receiver.py.
    for path in sorted(spool.glob('*.gz')):
        match = SPOOL_NAME.fullmatch(path.name)
        if match is None:
            raise ValueError('unexpected filename in local EdgeOne spool')
        tag, digest = match.groups()
        ingest(db, state, 'teo', tag, path.read_bytes(), digest)
        path.unlink()
        fsync_dir(spool)


def collect(db, state, logs, mode):
    config = get_config()
    local_node = config['archive']['local_node']
    if mode == 'nginx':
        known = {row[0] for row in db.execute("SELECT hash FROM batch WHERE source='nginx' AND tag=?", (local_node,))}
        for digest, data in log_files(logs, known):
            ingest(db, state, 'nginx', local_node, data, digest)
    else:
        drain_local(db, state, Path(config['paths']['local_spool']))
    failures = []
    nodes = (node for node in config['nodes'] if node != local_node) if mode == 'nginx' else (config['archive']['edge_node'],)
    for node in nodes:
        try:
            pull(db, state, mode, node)
        except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError, RuntimeError) as exc:
            failures.append(node)
            print(f'{mode}/{node} collection failed: {exc}', file=sys.stderr, flush=True)
    if mode == 'nginx':
        prune(db, state)
    else:
        archive_edgeone(db, state, flush=False)
    report(db, state)
    if failures:
        raise SystemExit(1)


def pack_qcloud(db, state, config, *, dry_run=False):
    cdn = config['cdn']
    result = compact_qcloud(db, state, cdn['account_id'], block_bytes=cdn['block_bytes'],
                            level=cdn['zstd_level'], dry_run=dry_run)
    print(json.dumps(result, sort_keys=True), flush=True)
    if result['missing'] or result['errors']:
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, help='Path to the site TOML file that overlays bundled defaults.')
    parser.add_argument('--state', type=Path)
    parser.add_argument('--logs', type=Path)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('export').add_argument('node')
    commands.add_parser('collect').add_argument('source', choices=('nginx', 'teo'))
    commands.add_parser('import-qcloud').add_argument('area', choices=('mainland', 'overseas'))
    commands.add_parser('report')
    commands.add_parser('archive-teo')
    commands.add_parser('archive-daily')
    commands.add_parser('compact-qcloud').add_argument('--dry-run', action='store_true')
    commands.add_parser('compact-nginx').add_argument('--dry-run', action='store_true')
    commands.add_parser('recount-errors').add_argument('--dry-run', action='store_true')
    commands.add_parser('recount-bytes').add_argument('--dry-run', action='store_true')
    commands.add_parser('layout-archives').add_argument('--dry-run', action='store_true')
    commands.add_parser('repartition-archives').add_argument('--dry-run', action='store_true')
    commands.add_parser('backfill-rankings').add_argument('--rebuild', action='store_true')
    commands.add_parser('rename-sources')
    args = parser.parse_args()
    config = configure(args.config)
    args.state = args.state or Path(config['paths']['state'])
    args.logs = args.logs or Path(config['paths']['nginx_logs'])
    if args.command == 'export' and args.node not in config['nodes']:
        parser.error('No exporter node is configured in the site TOML.')
    if args.command == 'export':
        export(args.state, args.logs, args.node)
        return
    if args.command == 'rename-sources':
        uri = (args.state.resolve() / 'traffic.sqlite3').as_uri()
        with closing(sqlite3.connect(f'{uri}?mode=rw', uri=True, timeout=60)) as db:
            print(json.dumps(rename_sources(db), sort_keys=True), flush=True)
        return
    if args.command in ('layout-archives', 'compact-nginx'):
        uri = (args.state.resolve() / 'traffic.sqlite3').as_uri()
        mode = 'ro' if args.dry_run else 'rw'
        with closing(sqlite3.connect(f'{uri}?mode={mode}', uri=True, timeout=60)) as db:
            migrate = compact_nginx if args.command == 'compact-nginx' else migrate_layout
            result = migrate(db, args.state, dry_run=args.dry_run)
        print(json.dumps(result, sort_keys=True), flush=True)
        if result['missing'] or result['errors']:
            raise SystemExit(1)
        return
    if args.command == 'compact-qcloud':
        uri = (args.state.resolve() / 'traffic.sqlite3').as_uri()
        mode = 'ro' if args.dry_run else 'rw'
        with closing(sqlite3.connect(f'{uri}?mode={mode}', uri=True, timeout=60)) as db:
            pack_qcloud(db, args.state, config, dry_run=args.dry_run)
        return
    if args.command == 'repartition-archives':
        uri = (args.state.resolve() / 'traffic.sqlite3').as_uri()
        mode = 'ro' if args.dry_run else 'rw'
        with closing(sqlite3.connect(f'{uri}?mode={mode}', uri=True, timeout=60)) as db:
            operations = {
                'teo': lambda dry: migrate_edge_segments(db, args.state, dry_run=dry),
                'qcloud': lambda dry: migrate_qcloud(db, args.state, config['cdn']['account_id'], dry_run=dry),
                'other': lambda dry: migrate_layout(db, args.state, dry_run=dry, include_segments=False,
                                                    include_qcloud=False),
            }
            results = {name: operation(True) for name, operation in operations.items()}
            if any(result['missing'] or result['errors'] for result in results.values()):
                print(json.dumps(results, sort_keys=True), flush=True)
                raise SystemExit(1)
            if not args.dry_run:
                init_qcloud_parts(db)
                results = {name: operation(False) for name, operation in operations.items()}
                if any(result['missing'] or result['errors'] for result in results.values()):
                    print(json.dumps(results, sort_keys=True), flush=True)
                    raise SystemExit(1)
                results['compaction'] = archive_edgeone(db, args.state)
                report(db, args.state)
        print(json.dumps(results, sort_keys=True), flush=True)
        return
    recount = args.command in ('recount-errors', 'recount-bytes')
    with closing(database(args.state, initialize_errors=not recount,
                          initialize_bytes=not recount or (args.command == 'recount-errors' and not args.dry_run))) as db:
        if args.command == 'collect':
            collect(db, args.state, args.logs, args.source)
        elif args.command == 'import-qcloud':
            data = sys.stdin.buffer.read(MAX_LOG + 1)
            if len(data) > MAX_LOG:
                raise ValueError('compressed file exceeds limit')
            ingest(db, args.state, 'qcloud', args.area, data)
        elif args.command in ('archive-teo', 'archive-daily'):
            prune(db, args.state)
            result = archive_edgeone(db, args.state, flush=args.command == 'archive-teo')
            print(json.dumps(result, sort_keys=True), flush=True)
            if args.command == 'archive-daily' and config['cdn']['account_id']:
                pack_qcloud(db, args.state, config)
            report(db, args.state)
        elif args.command == 'recount-errors':
            print(json.dumps(recount_errors(db, args.state, dry_run=args.dry_run), sort_keys=True), flush=True)
            if not args.dry_run:
                report(db, args.state)
        elif args.command == 'recount-bytes':
            print(json.dumps(recount_bytes(db, args.state, dry_run=args.dry_run), sort_keys=True), flush=True)
            if not args.dry_run:
                report(db, args.state)
        elif args.command == 'backfill-rankings':
            print(json.dumps(backfill_rankings(db, args.state, rebuild=args.rebuild), sort_keys=True), flush=True)
        else:
            report(db, args.state)


if __name__ == '__main__':
    main()
