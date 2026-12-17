"""Handles archive parsing, storage, and aggregation."""

import csv
import gzip
import hashlib
import io
import json
import math
import os
import re
import sqlite3
import tempfile
import zlib
from collections import defaultdict, deque
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from itertools import islice
from pathlib import Path

from shared.config import get_config
from shared.domains import archive_domain
from shared.layout import edge_segment_path, raw_batch_path, unclassified_path
from shared.nginx_frames import pack_rotation, rotation_path, verified_rotation
from shared.qcloud_blocks import prune_storage
from shared.qcloud_parts import init_qcloud_parts, partition_qcloud
from shared.storage import MAX_LOG, init_storage, is_packed, open_archive, read_archive
CST = timezone(timedelta(hours=8))


def retention_days():
    return get_config()['archive']['retention_days']


EDGE_SEGMENT_RAW = 16 * 1024 ** 2
EDGE_ARCHIVE_WINDOW = 2048
EDGE_DAY_NAME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}--([a-f0-9]{64})\.jsonl\.(?:gz|zst)')
HASH = re.compile(r'[a-f0-9]{64}')
HOST = re.compile(r'[a-z0-9._:\[\]-]{1,253}', re.I | re.ASCII)
NGINX = re.compile(rb'\[([^]]+)\] (\S+) .*? ([0-9]{3}) ([0-9]+) [0-9.]+ \S+ "[^"]*" "([^"]*)"')
NGINX_ESCAPE = re.compile(rb'\\x([0-9a-fA-F]{2})')


def nginx_time(row):
    """Read the completion timestamp, preserving Nginx's millisecond precision."""
    if row.get('msec'):
        match = re.fullmatch(r'([0-9]{1,12})\.([0-9]{1,6})', row['msec'])
        if not match:
            raise ValueError('Invalid Nginx timestamp')
        return datetime.fromtimestamp(int(match[1]), timezone.utc).replace(
            microsecond=int(match[2].ljust(6, '0')))
    return datetime.fromisoformat(row['time_iso8601'])


def nginx_record(line, hosts=None, *, with_time=False):
    """Normalize an archived record, optionally returning (row, timestamp).

    When supplied, hosts contains lowercase names with trailing dots removed.
    """
    return _nginx_record(line, hosts, with_time, with_rank=False)


def _nginx_record(line, hosts=None, with_time=False, with_rank=False):
    try:
        if line.lstrip().startswith(b'{'):
            row = json.loads(line)
            if not isinstance(row, dict) or row.get('schema') != 'traffic-nginx-v1':
                return None
            host = row.get('host')
            if not isinstance(host, str) or (hosts is not None and host.lower().rstrip('.') not in hosts):
                return None
            strings = ('time_iso8601', 'msec', 'request_method', 'request_uri',
                       'request_time', 'http_user_agent', 'request_id', 'eo_log_uuid')
            if any(not isinstance(row.get(key), str) for key in strings):
                return None
        else:
            match = NGINX.match(line)
            if not match:
                return None
            host = match[2].decode('ascii')
            if hosts is not None and host.lower().rstrip('.') not in hosts:
                return None
            decode = lambda value: NGINX_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), value).decode('utf-8', 'replace')
            request = line[match.end(2):match.start(3)].split()
            method, uri = (decode(request[0]), decode(request[1])) if len(request) == 3 else ('-', '-')
            row = dict(time_iso8601=datetime.strptime(match[1].decode('ascii'), '%d/%b/%Y:%H:%M:%S %z').isoformat(),
                       msec='', host=host, request_method=method, request_uri=uri,
                       status=match[3].decode('ascii'), bytes_sent=match[4].decode('ascii'),
                       request_time=line[match.end(4):].split(None, 1)[0].decode('ascii'),
                       http_user_agent=decode(match[5]), request_id='', eo_log_uuid='')
            if with_rank:
                tail = line[match.end(4):].split(None, 2)
                if len(tail) > 1:
                    row['remote_addr'] = decode(tail[1])
                if len(request) == 3:
                    row['server_protocol'] = decode(request[2])
        status, size = row.get('status'), row.get('bytes_sent')
        if (not isinstance(status, (str, int)) or isinstance(status, bool)
                or not isinstance(size, (str, int)) or isinstance(size, bool)
                or not 0 <= int(status) <= 599 or not 0 <= int(size) <= MAX_SQLITE_INTEGER
                or not HOST.fullmatch(host)):
            return None
        stamp = nginx_time(row)
        if stamp.utcoffset() is None:
            return None
        return (row, stamp) if with_time else row
    except (KeyError, ValueError, TypeError, UnicodeError, OverflowError, OSError, IndexError):
        return None


COUNTERS = ('requests', 'sent_bytes', 's2xx', 's3xx', 's4xx', 's5xx', 'monitor', 'cache_hits', 'errors',
            'request_bytes', 'total_bytes', 'request_bytes_known')
MAX_SQLITE_INTEGER = 2**63 - 1
ERROR_POLICY_VERSION = 1
_BYTE_TOTALS = ('sent_bytes', 'request_bytes', 'total_bytes')
_DAILY_BYTE_OVERFLOW = 'Daily total bytes exceed the SQLite signed 64-bit integer limit'


class _ByteSum:
    def __init__(self):
        self.total = 0

    def step(self, value):
        if value is not None:
            self.total += int(value)

    def finalize(self):
        return self.total if self.total <= MAX_SQLITE_INTEGER else str(self.total)


def register_byte_sum(db):
    """Make logneko_sum_bytes available without rounding large totals."""
    db.create_aggregate('logneko_sum_bytes', 1, _ByteSum)


def response_millis(source, record):
    """Return the logged request duration in milliseconds, if available."""
    if source == 'teo':
        field, scale = 'EdgeResponseTime', 1
    elif source == 'nginx':
        field, scale = 'request_time', 1000
    else:
        return None
    value = record.get(field) if isinstance(record, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        duration = float(value) * scale
    except (ValueError, OverflowError):
        return None
    return duration if math.isfinite(duration) and duration >= 0 else None


def request_size(source, record):
    """Return the logged inbound request size in bytes, if available."""
    if source == 'teo':
        field = 'RequestBytes'
    elif source == 'nginx':
        field = 'request_length'
    else:
        return None
    value = record.get(field) if isinstance(record, dict) else None
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        digits = value.lstrip('0')
        value = int(digits or '0') if len(digits) <= 19 else None
    return value if type(value) is int and 0 <= value <= MAX_SQLITE_INTEGER else None


def response_error(source, status, record=None):
    """Count status 0, 408, 5xx or an explicit EdgeOne phase.timeout once."""
    if status in (0, 408) or 500 <= status < 600:
        return True
    if source != 'teo' or not isinstance(record, dict):
        return False
    exception = record.get('EdgeException')
    if not isinstance(exception, str):
        return False
    phase, _, description = exception.partition('.')
    return bool(phase) and description == 'timeout'


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_dir(path):
    if not path.is_dir():
        durable_dir(path.parent)
        path.mkdir(exist_ok=True)
        fsync_dir(path.parent)


def save(path, data):
    durable_dir(path.parent)
    fd, temp = tempfile.mkstemp(prefix='.write-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
        fsync_dir(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def unpack(data):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(MAX_LOG + 1)
    if len(raw) > MAX_LOG:
        raise ValueError('uncompressed file exceeds limit')
    return raw




def as_monitor(ua):
    return isinstance(ua, str) and 'uptime-kuma' in ua.lower()


def nginx_rows(raw, *, with_errors=False, with_size=False, with_record=False):
    lines = io.BytesIO(raw) if isinstance(raw, bytes) else raw
    for line in lines:
        parsed = _nginx_record(line, with_time=True, with_rank=with_record)
        if parsed is not None:
            row, stamp = parsed
            status = int(row['status'])
            result = (stamp, row['host'], int(row['bytes_sent']), status,
                      as_monitor(row['http_user_agent']), False, '')
            if with_errors:
                result = (*result, response_error('nginx', status))
            if with_size:
                result = (*result, request_size('nginx', row))
            yield (*result, row) if with_record else result
            continue
        yield None


def edge_objects(raw):
    try:
        values = json.loads(raw)
    except (UnicodeError, ValueError):
        for line in io.BytesIO(raw):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except (UnicodeError, ValueError):
                yield None
        return
    yield from values if isinstance(values, list) else [values]


def edge_archive_objects(raw, path=None, *, start=0):
    """Verify the whole segment and decode records from the selected ordinal."""
    match = EDGE_DAY_NAME.fullmatch(Path(path).name) if path is not None else None
    if match is None:
        items = edge_objects(raw)
        yield from islice(items, start, None) if start else items
        return
    if hashlib.sha256(raw).hexdigest() != match[1]:
        raise ValueError('EdgeOne day archive SHA-256 mismatch')
    for envelope in _edge_archive_envelopes(raw, start=start):
        yield envelope['record']


def _edge_archive_envelopes(raw, *, start=0):
    # Day archives are JSON Lines. Skip preceding records before JSON decoding.
    for line in io.BytesIO(raw):
        if line.isspace():
            continue
        if start:
            start -= 1
            continue
        envelope = json.loads(line)
        if (not isinstance(envelope, dict) or envelope.get('_archive') != 'edgeone-day-v1'
                or not isinstance(envelope.get('batch_hash'), str) or not HASH.fullmatch(envelope['batch_hash'])
                or type(envelope.get('record_index')) is not int or envelope['record_index'] < 0
                or not isinstance(envelope.get('record'), dict)):
            raise ValueError('Invalid EdgeOne day archive record')
        yield envelope


def edge_request_id(row):
    request_id = row.get('RequestID', '')
    if not isinstance(request_id, str) or request_id in ('', '-'):
        return ''
    if row.get('RequestProtocol') == 'WebSocket':
        return request_id + '/' + str(row.get('LogTime', row.get('EdgeEndTime', '')))
    return request_id


def _edge_row(row, with_errors, with_size=False):
    stamp = datetime.fromisoformat(row['RequestTime'])
    status = int(row['EdgeResponseStatusCode'])
    result = (stamp, row['RequestHost'], int(row['EdgeResponseBytes']), status,
              as_monitor(row.get('RequestUA')), row.get('EdgeCacheStatus') == 'hit', edge_request_id(row))
    if with_errors:
        result = (*result, response_error('teo', status, row))
    return (*result, request_size('teo', row)) if with_size else result


def _edge_check(row):
    return row.get('RequestHost') == '-' or (row.get('ClientIP') == '0.0.0.0'
                                             and row.get('RequestHost') == 'www.tencent.com')


def edge_rows(raw, *, with_errors=False, with_size=False, with_record=False):
    for row in edge_objects(raw):
        if isinstance(row, dict):
            if _edge_check(row):
                continue  # EdgeOne connectivity checks
            try:
                result = _edge_row(row, with_errors, with_size)
                yield (*result, row) if with_record else result
                continue
            except (TypeError, ValueError, KeyError, OverflowError):
                pass
        yield None

def cdn_rows(raw, *, with_errors=False, with_size=False, with_record=False):
    from shared.cdn import parse_line

    for line in io.BytesIO(raw):
        row = parse_line(line)
        if row is None:
            yield None
        else:
            result = (*row, '', response_error('qcloud', row[3])) if with_errors else (*row, '')
            if with_size:
                result = (*result, None)
            yield (*result, line) if with_record else result


def database(state, *, initialize_errors=True, initialize_bytes=True):
    db = sqlite3.connect(state / 'traffic.sqlite3', timeout=60)
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('PRAGMA synchronous=FULL')
    db.executescript('''
        CREATE TABLE IF NOT EXISTS batch (
            source TEXT, tag TEXT, hash TEXT, stored_day TEXT, path TEXT, compressed_hash TEXT,
            bytes INTEGER, rows INTEGER, invalid INTEGER, PRIMARY KEY (source, tag, hash)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS edge_seen (
            tag TEXT, request_id TEXT, day TEXT, PRIMARY KEY (tag, request_id)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS edge_seen_day ON edge_seen(day);
        CREATE TABLE IF NOT EXISTS daily (
            day TEXT, source TEXT, tag TEXT, profile TEXT, host TEXT,
            requests INTEGER, sent_bytes INTEGER, s2xx INTEGER, s3xx INTEGER,
            s4xx INTEGER, s5xx INTEGER, monitor INTEGER, cache_hits INTEGER, errors INTEGER NOT NULL DEFAULT 0,
            request_bytes INTEGER NOT NULL DEFAULT 0, total_bytes INTEGER NOT NULL DEFAULT 0,
            request_bytes_known INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (day, source, tag, host)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS batch_path ON batch(path) WHERE path IS NOT NULL;
        CREATE INDEX IF NOT EXISTS edge_pending ON batch(stored_day,tag,hash)
            WHERE source='teo' AND path IS NOT NULL;
        CREATE TABLE IF NOT EXISTS edge_segment (
            tag TEXT, hash TEXT, day TEXT, stored_day TEXT, path TEXT, compressed_hash TEXT,
            bytes INTEGER, raw_bytes INTEGER, records INTEGER, PRIMARY KEY (tag, hash)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS edge_segment_day ON edge_segment(day);
        CREATE INDEX IF NOT EXISTS edge_segment_path ON edge_segment(path);
        CREATE TABLE IF NOT EXISTS edge_packed (
            tag TEXT, hash TEXT, records INTEGER, unclassified INTEGER, packed_day TEXT,
            PRIMARY KEY (tag, hash)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS edge_member (
            tag TEXT, batch_hash TEXT, segment_hash TEXT,
            PRIMARY KEY (tag, batch_hash, segment_hash)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS edge_member_segment ON edge_member(tag,segment_hash);
        CREATE TABLE IF NOT EXISTS archive_gc (path TEXT PRIMARY KEY) WITHOUT ROWID;
    ''')
    init_qcloud_parts(db)
    init_storage(db)
    migrate_errors = initialize_errors and _error_policy_version(db) != ERROR_POLICY_VERSION
    migrate_bytes = initialize_bytes and not _has_byte_accounting(db)
    if migrate_errors or migrate_bytes:
        db.execute('BEGIN IMMEDIATE')
        with db:
            if migrate_errors:
                _initialize_errors(db)
            if migrate_bytes:
                _initialize_bytes(db)
    from shared.rollup import init_rollups

    init_rollups(db)
    return db


def _error_policy_version(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='error_policy'").fetchone():
        row = db.execute('SELECT version FROM error_policy WHERE id=1').fetchone()
        if row is not None:
            return row[0]
    return None


def _initialize_errors(db):
    version = _error_policy_version(db)
    if version == ERROR_POLICY_VERSION:
        return
    if version is not None:
        raise ValueError(f'Unsupported error policy version: {version}')
    if not any(row[1] == 'errors' for row in db.execute('PRAGMA table_info(daily)')):
        db.execute('ALTER TABLE daily ADD COLUMN errors INTEGER NOT NULL DEFAULT 0')
    db.execute('''CREATE TABLE IF NOT EXISTS error_policy (
        id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER NOT NULL
    )''')
    # No row for a daily bucket means its count is exact. A coverage gap tracks
    # requests not classified individually; all of their 5xx are still known.
    db.execute('''CREATE TABLE IF NOT EXISTS error_coverage (
        day TEXT, source TEXT, tag TEXT, host TEXT,
        unverified_requests INTEGER NOT NULL CHECK (unverified_requests>0),
        PRIMARY KEY (day, source, tag, host)
    ) WITHOUT ROWID''')
    db.execute('UPDATE daily SET errors=s5xx WHERE errors<>s5xx')
    db.execute('''INSERT INTO error_coverage
        SELECT day,source,tag,host,requests FROM daily WHERE requests>0''')
    db.execute('INSERT INTO error_policy VALUES (1,?)', (ERROR_POLICY_VERSION,))


def _has_byte_accounting(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='byte_accounted'").fetchone() is not None


def _initialize_bytes(db):
    columns = {row[1] for row in db.execute('PRAGMA table_info(daily)')}
    for column in ('request_bytes', 'total_bytes', 'request_bytes_known'):
        if column not in columns:
            db.execute(f'ALTER TABLE daily ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0')
    if 'total_bytes' not in columns:
        if db.execute("SELECT 1 FROM daily WHERE typeof(sent_bytes)<>'integer' OR sent_bytes<0 LIMIT 1").fetchone():
            raise ValueError('Cannot initialize daily total bytes from invalid legacy sent_bytes')
        db.execute('UPDATE daily SET total_bytes=sent_bytes')
    db.execute('''CREATE TABLE IF NOT EXISTS byte_accounted (
        source TEXT, tag TEXT, hash TEXT, PRIMARY KEY (source, tag, hash)
    ) WITHOUT ROWID''')


def daily_error_column(db):
    """Use severe counts only when versioned; 5xx is the legacy lower bound."""
    return 'errors' if _error_policy_version(db) == ERROR_POLICY_VERSION else 's5xx'


def error_gap_count(db, dates, source='', host=''):
    """Requests whose severe-error status is not individually recoverable."""
    source = '' if source in ('all', 'merged') else source
    if daily_error_column(db) == 'errors':
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='error_coverage'").fetchone():
            return 0
        table, metric = 'error_coverage', 'unverified_requests'
    else:
        table, metric = 'daily', 'requests'
    return db.execute(f'''SELECT COALESCE(SUM({metric}),0) FROM {table}
        WHERE day BETWEEN ? AND ? AND (?='' OR source=?) AND instr(host,?)>0''',
        (*(day.isoformat() for day in dates), source, source, host.lower())).fetchone()[0]


def profile_for(source, tag):
    if source == 'nginx':
        return get_config()['nodes'].get(tag, {}).get('nginx_profile', 'Intl')
    if tag == 'mainland' or tag.endswith('-mainland'):
        return 'CN'
    return 'Intl' if tag == 'overseas' or tag.endswith('-overseas') else 'Unspecified'


def _event_bucket(stamp, host, size, status, receipt):
    if (not isinstance(host, str) or not HOST.fullmatch(host) or stamp.utcoffset() is None
            or not 0 <= size <= MAX_SQLITE_INTEGER or not 0 <= status <= 599):
        return None
    try:
        day = stamp.astimezone(CST).date()
    except OverflowError:
        return None
    if not receipt - timedelta(days=retention_days()) <= day <= receipt + timedelta(days=1):
        return None
    return day.isoformat(), host.lower().rstrip('.')


def ingest(db, state, source, tag, data, expected=None, *, account_id=None):
    from shared.rollup import rank_labels, record_rollup

    with ExitStack() as resources:
        rotation = None
        if source == 'nginx':
            staged = resources.enter_context(tempfile.NamedTemporaryFile(dir=state))
            rotation = pack_rotation(io.BytesIO(data) if isinstance(data, bytes) else data, staged)
            digest = rotation.digest
        else:
            raw = unpack(data)
            digest = hashlib.sha256(raw).hexdigest()
        if expected is not None and digest != expected:
            raise ValueError(f'{source}/{tag} SHA-256 mismatch')
        if rotation is not None and db.execute(
                "SELECT 1 FROM batch WHERE source='nginx' AND tag=? AND hash=?", (tag, digest)).fetchone():
            return False
        today = datetime.now(CST).date()
        stored = today.isoformat()
        if rotation is not None:
            path = rotation_path(tag, stored, digest)
            rotation.publish(db, state, path)
        db.execute('BEGIN IMMEDIATE')
        resources.enter_context(db)
        if rotation is None and db.execute('SELECT 1 FROM batch WHERE source=? AND tag=? AND hash=?',
                                           (source, tag, digest)).fetchone():
            return False
        parts = []
        if rotation is not None:
            rotation.index(db, path)
            raw = resources.enter_context(open_archive(state, path, db=db))
        elif source == 'qcloud':
            account_id = get_config()['cdn']['account_id'] if account_id is None else account_id
            path, parts, data = partition_qcloud(state, account_id, digest, raw, data, tag=tag)
        else:
            path = raw_batch_path(source, tag, stored, digest).as_posix()
        totals = defaultdict(lambda: [0] * len(COUNTERS))
        count = invalid = 0
        parser = {'nginx': nginx_rows, 'teo': edge_rows, 'qcloud': cdn_rows}[source]

        def observations():
            nonlocal count, invalid
            for row in parser(raw, with_errors=True, with_size=True, with_record=True):
                key = _event_bucket(*row[:4], today) if row is not None else None
                if key is None:
                    invalid += 1
                    continue
                _, _, size, status, monitor, hit, request_id, error, inbound, record = row
                if request_id and not db.execute('INSERT OR IGNORE INTO edge_seen VALUES (?,?,?)',
                                                 (tag, request_id, key[0])).rowcount:
                    continue
                bucket = totals[key]
                known = inbound is not None
                inbound = inbound if known else 0
                for i, value in enumerate((1, size, status // 100 == 2, status // 100 == 3,
                                           status // 100 == 4, status // 100 == 5, monitor, hit, error,
                                           inbound, size + inbound, known)):
                    bucket[i] += value
                count += 1
                yield key[0], rank_labels(source, record, row)
        record_rollup(db, source, tag, observations())
        columns = ('day', 'source', 'tag', 'profile', 'host', *COUNTERS)
        total_index = COUNTERS.index('total_bytes')
        if any(counts[total_index] > MAX_SQLITE_INTEGER for counts in totals.values()):
            raise ValueError(_DAILY_BYTE_OVERFLOW)
        update = ', '.join(f'{col}={col}+excluded.{col}' for col in COUNTERS)
        profile = profile_for(source, tag)
        written = db.executemany(f'''INSERT INTO daily ({','.join(columns)}) VALUES ({','.join('?' for _ in columns)})
                                    ON CONFLICT DO UPDATE SET {update}
                                    WHERE daily.total_bytes <= {MAX_SQLITE_INTEGER} - excluded.total_bytes''',
                                ((day, source, tag, profile, host, *counts)
                                 for (day, host), counts in totals.items()))
        if written.rowcount != len(totals):
            raise ValueError(_DAILY_BYTE_OVERFLOW)
        if rotation is not None:
            compressed_hash, size = rotation.compressed_hash, rotation.size
        else:
            save(state / path, data)
            compressed_hash, size = hashlib.sha256(data).hexdigest(), len(data)
        for _, relative, packed in parts:
            if relative != path:
                save(state / relative, packed)
        db.executemany('INSERT INTO qcloud_part VALUES (?,?,?,?,?)',
                       ((tag, digest, day, relative, digest if relative == path else hashlib.sha256(unpack(packed)).hexdigest())
                        for day, relative, packed in parts))
        db.execute('''INSERT INTO batch (source,tag,hash,stored_day,path,compressed_hash,bytes,rows,invalid)
                      VALUES (?,?,?,?,?,?,?,?,?)''',
                   (source, tag, digest, stored, path, compressed_hash, size, count, invalid))
        db.execute('INSERT INTO byte_accounted (source,tag,hash) VALUES (?,?,?)', (source, tag, digest))
    print(f'{source}/{tag}: {count} records, {invalid} unparsed, {size} compressed bytes', flush=True)
    return True


def _recount_raw(state, path, compressed_hash, raw_hash, size, *, db=None):
    try:
        return read_archive(state, path, raw_hash=raw_hash, compressed_hash=compressed_hash,
                            compressed_size=size, db=db)
    except (OSError, EOFError, ValueError, zlib.error) as exc:
        raise ValueError(f'Cannot recount archive {path}: {exc}') from exc


def _recount_rows(db, state, source, path, compressed, digest, size, **options):
    if source == 'nginx' and path.endswith('.log.zst'):
        try:
            with verified_rotation(db, state, path, digest, compressed, size) as lines:
                yield from nginx_rows(lines, **options)
        except (OSError, EOFError, ValueError) as exc:
            raise ValueError(f'Cannot recount archive {path}: {exc}') from exc
    else:
        raw = _recount_raw(state, path, compressed, digest, size, db=db)
        parser = nginx_rows if source == 'nginx' else cdn_rows
        yield from parser(raw, **options)


def _recount_batch_rows(db, state, observe, stats, pending=None, *, record_labels=None):
    batches = db.execute('''SELECT source,tag,hash,stored_day,path,compressed_hash,bytes,rows,invalid
        FROM batch WHERE source IN ('nginx','qcloud') AND path IS NOT NULL''')
    for source, tag, digest, stored, path, compressed, size, accepted, rejected in batches:
        receipt = datetime.fromisoformat(stored).date()
        valid = invalid = 0
        with_size = source == 'nginx' and pending is not None and (source, tag, digest) in pending
        for row in _recount_rows(db, state, source, path, compressed, digest, size, with_errors=True,
                                 with_size=with_size, with_record=record_labels is not None):
            key = _event_bucket(*row[:4], receipt) if row is not None else None
            if key is None:
                invalid += 1
                continue
            day, host = key
            five = row[3] >= 500
            observe((day, source, tag, host), five, row[7] and not five, row[8] if with_size else None)
            if record_labels is not None:
                record_labels((day, source, tag, host), row[-1], row)
            valid += 1
        if valid != accepted or invalid != rejected:
            raise ValueError(f'{source}/{tag} recount does not match the retained batch receipt: {path}')
        stats[source]['batches'] += 1


def _verify_edge_receipts(receipts, assigned, ambiguous):
    spare = {batch: accepted - assigned.get(batch, 0) for batch, (_, accepted) in receipts.items()}
    if any(count < 0 for count in spare.values()) or sum(spare.values()) != len(ambiguous):
        raise ValueError('EdgeOne recount does not match the retained batch receipt totals')
    if not ambiguous:
        return
    # These observations agree on the daily contribution, not on which batch
    # first accepted them. Check that each can consume one proven receipt slot.
    holders = defaultdict(set)
    placed = [None] * len(ambiguous)
    for index in range(len(ambiguous)):
        queue, parents = deque([index]), {}
        while queue:
            candidate = queue.popleft()
            for batch in ambiguous[candidate]:
                if not spare[batch] or batch in parents:
                    continue
                parents[batch] = candidate
                if len(holders[batch]) < spare[batch]:
                    break
                queue.extend(holders[batch])
            else:
                continue
            break
        else:
            raise ValueError('EdgeOne recount cannot satisfy the retained batch receipt totals')
        while True:
            candidate = parents[batch]
            previous = placed[candidate]
            holders[batch].add(candidate)
            placed[candidate] = batch
            if previous is None:
                break
            holders[previous].remove(candidate)
            batch = previous


def _recount_edgeone(db, state, keys, add, stats, pending=None, *, labels=None):
    first, conflicts, valid, assigned = {}, {}, defaultdict(int), defaultdict(int)
    receipts, original, packed = {}, set(), {}
    seen = db.cursor()
    byte_batches = {(tag, digest) for source, tag, digest in pending if source == 'teo'} if pending else ()

    def observe(batch, index, item, segment_day=None):
        tag, digest = batch
        receipt, accepted = receipts[batch]
        if not accepted or not isinstance(item, dict) or _edge_check(item):
            return
        try:
            with_size = batch in byte_batches
            row = _edge_row(item, True, with_size)
            key = _event_bucket(*row[:4], receipt)
        except (KeyError, OverflowError, TypeError, ValueError):
            return
        if key is None:
            return
        day, host = key
        if segment_day is not None and segment_day != day:
            raise ValueError(f'EdgeOne day archive contains an event from {day}, expected {segment_day}')
        key = keys.get((day, 'teo', tag, host))
        five = row[3] >= 500
        extra = row[7] and not five
        request_id = row[6]
        inbound = labels(item, row) if labels is not None else row[8] if with_size else None
        valid[batch] += 1
        if not request_id:
            add(key, five, extra, inbound)
            assigned[batch] += 1
            return
        identity = (tag, request_id)
        winner = seen.execute('SELECT day FROM edge_seen WHERE tag=? AND request_id=?', identity).fetchone()
        if winner and winner[0] != day:
            return
        candidate = (receipt, digest, index, key, five, extra, inbound)
        previous = first.get(identity)
        if previous is None or receipt < previous[0]:
            first[identity] = candidate
            conflicts.pop(identity, None)
        elif receipt == previous[0]:
            # The envelope preserves record order even when a batch was split.
            by_batch = conflicts.get(identity)
            if digest == previous[1] and by_batch is None:
                if index < previous[2]:
                    first[identity] = candidate
            else:
                if by_batch is None:
                    by_batch = conflicts[identity] = {previous[1]: previous}
                prior = by_batch.get(digest)
                if prior is None or index < prior[2]:
                    by_batch[digest] = candidate

    # For unclassified packed records the quarantined original, when present,
    # is authoritative. Still check its segments, but don't count them again.
    batches = db.execute('''SELECT tag,hash,stored_day,path,compressed_hash,bytes,rows FROM batch
        WHERE source='teo' AND path IS NOT NULL''')
    for tag, digest, stored, path, compressed, size, accepted in batches:
        batch = tag, digest
        receipts[batch] = (datetime.fromisoformat(stored).date(), accepted)
        original.add(batch)
        raw = _recount_raw(state, path, compressed, digest, size, db=db)
        for index, item in enumerate(edge_objects(raw)):
            observe(batch, index, item)
        del raw
        stats['batches'] += 1

    segments = db.execute('SELECT tag,hash,day,stored_day,path,compressed_hash,bytes,raw_bytes,records FROM edge_segment')
    for tag, digest, day, stored, path, compressed, size, raw_size, records in segments:
        receipt = datetime.fromisoformat(stored).date()
        members = {}
        for batch_hash, accepted, count, unclassified in db.execute('''SELECT m.batch_hash,b.rows,p.records,p.unclassified
            FROM edge_member m LEFT JOIN batch b ON b.source='teo' AND b.tag=m.tag
                AND b.hash=m.batch_hash AND b.stored_day=?
            LEFT JOIN edge_packed p ON p.tag=m.tag AND p.hash=m.batch_hash
            WHERE m.tag=? AND m.segment_hash=?''', (stored, tag, digest)):
            if accepted is None or count is None or unclassified is None or min(count, unclassified) < 0:
                raise ValueError(f'Invalid EdgeOne batch provenance in {path}')
            batch = tag, batch_hash
            if pending is not None and unclassified and batch not in original:
                raise ValueError(f'Missing unclassified EdgeOne batch provenance in {path}')
            members[batch_hash] = batch
            receipts[batch] = (receipt, accepted)
            if batch not in packed:
                # One bit per original record proves each envelope index is unique.
                packed[batch] = [count, count + unclassified, bytearray((count + unclassified + 7) // 8)]
        match = EDGE_DAY_NAME.fullmatch(Path(path).name)
        if not match or match[1] != digest or not match[0].startswith(stored + '--'):
            raise ValueError(f'Invalid EdgeOne day archive name: {path}')
        raw = _recount_raw(state, path, compressed, digest, size, db=db)
        if len(raw) != raw_size:
            raise ValueError(f'Invalid EdgeOne raw size in {path}')
        count, seen_members = 0, set()
        for item in _edge_archive_envelopes(raw):
            batch_hash = item['batch_hash']
            if batch_hash not in members:
                raise ValueError(f'Invalid EdgeOne batch membership in {path}')
            batch = members[batch_hash]
            proof = packed[batch]
            index = item['record_index']
            byte, bit = divmod(index, 8)
            if index >= proof[1] or proof[2][byte] & (1 << bit):
                raise ValueError(f'Invalid or repeated EdgeOne record index in {path}')
            proof[2][byte] |= 1 << bit
            proof[0] -= 1
            seen_members.add(batch_hash)
            if batch not in original:
                observe(batch, index, item['record'], day)
            count += 1
        del raw
        if count != records or seen_members != members.keys():
            raise ValueError(f'Invalid EdgeOne record count or membership in {path}')
        stats['segments'] += 1
    if any(remaining for remaining, _, _ in packed.values()):
        raise ValueError('EdgeOne packed recount does not match the retained record totals')
    packed.clear()

    ambiguous = []
    while first:
        identity, candidate = first.popitem()
        tag, _ = identity
        candidates = conflicts.pop(identity, None)
        if candidates:
            # A batch that counted every valid observation proves which copy it accepted,
            # even when competing receipts have the same day-level timestamp.
            proven = [entry for digest, entry in candidates.items()
                      if valid[tag, digest] == receipts[tag, digest][1]]
            choices = proven or candidates.values()
            outcomes = {entry[3:6] for entry in choices}
            if len(proven) > 1 or len(outcomes) != 1:
                raise ValueError(f'Cannot resolve conflicting EdgeOne receipts for {tag}')
            key, five, extra = outcomes.pop()
            # Only credit a known size if every possible winner is an unaccounted
            # copy with that size. Prior accounting appears as unknown here.
            sizes = {entry[6] for entry in choices}
            inbound = sizes.pop() if len(sizes) == 1 else None
            if labels is not None and inbound is None:
                columns = zip(*(entry[6] for entry in choices), strict=True)
                inbound = tuple(values[0] if all(value == values[0] for value in values) else None
                                for values in columns)
            choices = tuple((tag, entry[1]) for entry in choices)
            if len(choices) > 1:
                ambiguous.append(choices)
            else:
                assigned[choices[0]] += 1
        else:
            _, digest, _, key, five, extra, inbound = candidate
            assigned[tag, digest] += 1
        add(key, five, extra, inbound)
    _verify_edge_receipts(receipts, assigned, ambiguous)


def recount_errors(db, state, *, dry_run=False):
    """Rebuild severe counts from retained raw under the collector lock.

    A write reservation holds the database snapshot through validation and
    publication. Dry runs and failures leave error counts and metadata unchanged.
    """
    db.execute('BEGIN IMMEDIATE')
    with db:
        _initialize_errors(db)
        daily = {tuple(row[:4]): tuple(row[4:]) for row in db.execute('''SELECT d.day,d.source,d.tag,d.host,
            d.requests,d.s5xx,d.errors,COALESCE(c.unverified_requests,0)
            FROM daily d LEFT JOIN error_coverage c USING (day,source,tag,host)''')}
        observed = defaultdict(lambda: [0, 0, 0])
        sources = defaultdict(lambda: dict(batches=0, segments=0, requests=0, covered_requests=0,
                                            unverified_requests=0, errors=0))

        def add(key, five, extra, _inbound):
            if key not in daily:
                raise ValueError('Retained archive record has no daily bucket')
            counts = observed[key]
            counts[0] += 1
            counts[1] += five
            counts[2] += extra

        _recount_batch_rows(db, state, add, sources)
        _recount_edgeone(db, state, {key: key for key in daily if key[1] == 'teo'}, add, sources['teo'])
        updates, gaps, exact = [], [], []
        for key, (requests, base, previous, unverified) in daily.items():
            covered, five, extra = observed.get(key, (0, 0, 0))
            if five > base or covered - five > requests - base:
                raise ValueError(f'Recount exceeds recorded requests or status counts for {key[1]}/{key[2]}')
            missing = requests - covered
            verified = base + extra
            if missing and not unverified and verified > previous:
                raise ValueError(f'Recount contradicts an exact severe count for {key[1]}/{key[2]}')
            # Previous values have already been migrated to this policy. Keep
            # valid counts through raw expiry, never an unversioned 4xx total.
            value = max(previous, verified) if missing else verified
            remaining = min(unverified, missing)
            source = sources[key[1]]
            source['requests'] += requests
            source['covered_requests'] += covered
            source['unverified_requests'] += remaining
            source['errors'] += value
            if value != previous:
                updates.append((value, *key))
            if remaining and remaining != unverified:
                gaps.append((*key, remaining))
            elif unverified and not remaining:
                exact.append(key)
        if dry_run:
            db.rollback()
        else:
            db.executemany('UPDATE daily SET errors=? WHERE day=? AND source=? AND tag=? AND host=?', updates)
            db.executemany('INSERT OR REPLACE INTO error_coverage VALUES (?,?,?,?,?)', gaps)
            db.executemany('DELETE FROM error_coverage WHERE day=? AND source=? AND tag=? AND host=?', exact)
        return dict(policy_version=ERROR_POLICY_VERSION, sources=dict(sources),
                    **{metric: sum(source[metric] for source in sources.values())
                       for metric in ('requests', 'covered_requests', 'unverified_requests', 'errors')})


def recount_bytes(db, state, dry_run=False):
    """Backfill verified inbound bytes without losing totals when raw expires."""
    db.execute('BEGIN IMMEDIATE')
    with db:
        _initialize_bytes(db)
        daily = {tuple(row[:4]): tuple(row[4:]) for row in db.execute('''SELECT day,source,tag,host,
            requests,s5xx,sent_bytes,request_bytes,request_bytes_known FROM daily''')}
        pending = set(db.execute('''SELECT b.source,b.tag,b.hash FROM batch b
            LEFT JOIN byte_accounted a USING (source,tag,hash)
            WHERE a.hash IS NULL AND b.source IN ('nginx','teo','qcloud') AND
                (b.path IS NOT NULL OR (b.source='teo' AND EXISTS
                    (SELECT 1 FROM edge_member m WHERE m.tag=b.tag AND m.batch_hash=b.hash)))'''))
        observed = defaultdict(lambda: [0, 0, 0, 0])
        metrics = ('requests', 'covered_requests', 'request_bytes_known', 'unknown_requests',
                   'request_bytes', 'sent_bytes', 'total_bytes')
        sources = defaultdict(lambda: dict.fromkeys(('batches', 'segments', *metrics), 0))

        def add(key, five, _extra, inbound):
            if key not in daily:
                raise ValueError('Retained archive record has no daily bucket')
            counts = observed[key]
            counts[0] += 1
            counts[1] += five
            if inbound is not None:
                counts[2] += 1
                counts[3] += inbound

        _recount_batch_rows(db, state, add, sources, pending)
        _recount_edgeone(db, state, {key: key for key in daily if key[1] == 'teo'},
                         add, sources['teo'], pending)
        updates = []
        for key, (requests, s5xx, sent, inbound, known) in daily.items():
            covered, five, added_known, added_bytes = observed.get(key, (0, 0, 0, 0))
            if five > s5xx or covered - five > requests - s5xx or known + added_known > requests:
                raise ValueError(f'Byte recount exceeds recorded requests or status counts for {key[1]}/{key[2]}')
            inbound += added_bytes
            total = sent + inbound
            if total > MAX_SQLITE_INTEGER:
                raise ValueError(_DAILY_BYTE_OVERFLOW)
            known += added_known
            stats = sources[key[1]]
            stats['requests'] += requests
            stats['covered_requests'] += covered
            stats['request_bytes_known'] += known
            stats['unknown_requests'] += requests - known
            stats['request_bytes'] += inbound
            stats['sent_bytes'] += sent
            stats['total_bytes'] += total
            if added_known:
                updates.append((inbound, total, known, *key))
        if dry_run:
            db.rollback()
        else:
            db.executemany('''UPDATE daily SET request_bytes=?,total_bytes=?,request_bytes_known=?
                WHERE day=? AND source=? AND tag=? AND host=?''', updates)
            db.executemany('INSERT INTO byte_accounted (source,tag,hash) VALUES (?,?,?)', pending)
        return dict(sources=dict(sources), **{metric: sum(source[metric] for source in sources.values())
                                             for metric in metrics})


def backfill_rankings(db, state, *, rebuild=False):
    """Load verified observations, rebuilding only when all history is recoverable."""
    from shared.rollup import rank_labels, record_rollup

    db.execute('BEGIN IMMEDIATE')
    with db:
        if rebuild:
            for table in ('rank_coverage', 'rank_counts', 'rank_samples'):
                db.execute(f'DELETE FROM {table}')
        elif db.execute('SELECT 1 FROM rank_coverage LIMIT 1').fetchone():
            raise ValueError('Historical backfill requires an empty ranking index')
        daily = {tuple(row[:4]): row[4] for row in db.execute(
            'SELECT day,source,tag,host,requests FROM daily')}
        indexed = defaultdict(int)
        chunk = defaultdict(list)
        stats = defaultdict(lambda: dict(batches=0, segments=0))

        def add(key, labels):
            indexed[key] += 1
            if key not in daily or indexed[key] > daily[key]:
                raise ValueError('Historical rank coverage exceeds the daily ledger')
            day, source, tag, _ = key
            group = chunk[source, tag]
            group.append((day, labels))
            if len(group) == 4096:
                record_rollup(db, source, tag, group)
                group.clear()

        _recount_batch_rows(db, state, lambda *_: None, stats,
                            record_labels=lambda key, item, row: add(key, rank_labels(key[1], item, row)))
        _recount_edgeone(db, state, {key: key for key in daily if key[1] == 'teo'},
                         lambda key, _five, _extra, labels: add(key, labels), stats['teo'],
                         labels=lambda item, row: rank_labels('teo', item, row))
        for (source, tag), group in chunk.items():
            record_rollup(db, source, tag, group)
        if rebuild and sum(indexed.values()) != sum(daily.values()):
            raise ValueError('Cannot rebuild rankings without complete historical raw coverage')
    return dict(indexed=sum(indexed.values()), total=sum(daily.values()), sources=dict(stats))

def rename_sources(db):
    """Atomically rename indexed source IDs, retaining existing file locators."""
    changes = (('edgeone', 'teo'), ('cdn', 'qcloud'))
    tables = ('batch', 'daily', 'error_coverage', 'byte_accounted',
              'rank_coverage', 'rank_counts', 'rank_samples')
    db.execute('BEGIN IMMEDIATE')
    with db:
        existing = {name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        moved = {}
        for table in tables:
            if table in existing:
                moved[table] = sum(db.execute(f'UPDATE {table} SET source=? WHERE source=?', (new, old)).rowcount
                                   for old, new in changes)
        if 'rank_counts' in existing:
            for old, new in changes:
                db.execute("UPDATE rank_counts SET label=? WHERE mode='source' AND label=?", (new, old))
    return moved



def archive_units(db, dates, source='', tag='', *, include_empty=False):
    """Snapshot legacy batch files and event-day segments for read-only viewers."""
    first = (dates[0] - timedelta(days=1)).isoformat()
    last = (dates[1] + timedelta(days=retention_days())).isoformat()
    db.execute('SAVEPOINT logneko_archive_units')
    try:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('edge_segment','edge_packed','qcloud_part')")}
        packed_filter = "AND (source<>'teo' OR NOT EXISTS (SELECT 1 FROM edge_packed p WHERE p.tag=batch.tag AND p.hash=batch.hash))" if 'edge_packed' in tables else ''
        if 'qcloud_part' in tables:
            packed_filter += " AND (source<>'qcloud' OR NOT EXISTS (SELECT 1 FROM qcloud_part p WHERE p.tag=batch.tag AND p.batch_hash=batch.hash))"
        units = db.execute(f'''SELECT source,tag,hash,stored_day,path FROM batch
            WHERE stored_day BETWEEN ? AND ? AND path IS NOT NULL
            AND (?='' OR source=?) AND (?='' OR tag=?) AND (? OR rows>0) {packed_filter}''',
            (first, last, source, source, tag, tag, include_empty)).fetchall()
        if 'qcloud_part' in tables and source in ('', 'qcloud'):
            units.extend(('qcloud', area, digest, stored, path)
                         for area, digest, stored, path in db.execute('''SELECT p.tag,p.raw_hash,b.stored_day,p.path
                             FROM qcloud_part p JOIN batch b ON b.source='qcloud' AND b.tag=p.tag AND b.hash=p.batch_hash
                             WHERE p.day BETWEEN ? AND ? AND (?='' OR p.tag=?) AND b.path IS NOT NULL AND (? OR b.rows>0)''',
                             (dates[0].isoformat(), dates[1].isoformat(), tag, tag, include_empty)))
        if 'edge_segment' in tables and source in ('', 'teo'):
            units.extend(('teo', feed, 'daily:' + digest, stored, path)
                         for feed, digest, stored, path in db.execute('''SELECT tag,hash,stored_day,path
                             FROM edge_segment WHERE day BETWEEN ? AND ? AND (?='' OR tag=?)''',
                             (dates[0].isoformat(), dates[1].isoformat(), tag, tag)).fetchall())
    finally:
        db.execute('RELEASE logneko_archive_units')
    return sorted(units, key=lambda row: row[:3])


def archive_gc(db, state):
    """Finish durable write intents and retired-file cleanup after a restart."""
    while True:
        paths = [row[0] for row in db.execute('SELECT path FROM archive_gc ORDER BY path LIMIT 256')]
        if not paths:
            return
        parents = set()
        for relative in paths:
            if _archive_referenced(db, relative):
                continue
            path = state / relative
            path.unlink(missing_ok=True)
            if path.parent.is_dir():
                parents.add(path.parent)
        for parent in parents:
            fsync_dir(parent)
        with db:
            db.executemany('DELETE FROM archive_gc WHERE path=?', ((path,) for path in paths))


def _archive_referenced(db, relative):
    if relative.startswith('raw/qcloud/'):
        if relative.endswith('.zst'):
            return (db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='qcloud_block'").fetchone()
                    and db.execute('SELECT 1 FROM qcloud_block WHERE path=?', (relative,)).fetchone()) is not None
        if is_packed(db, relative):
            return False
    sql = 'SELECT 1 FROM batch WHERE path=? UNION ALL SELECT 1 FROM edge_segment WHERE path=?'
    args = (relative, relative)
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='qcloud_part'").fetchone():
        sql += ' UNION ALL SELECT 1 FROM qcloud_part WHERE path=?'
        args += (relative,)
    return db.execute(sql + ' LIMIT 1', args).fetchone() is not None


def _stage_edge_archive(db, state, relative, data, raw_hash):
    if not _archive_referenced(db, relative):
        with db:
            db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (relative,))
    path = state / relative
    if path.exists():
        read_archive(state, relative, raw_hash=raw_hash, db=db)
        return path.read_bytes()
    save(path, data)
    return data


def _edge_compressor():
    import zstandard as zstd

    return zstd.ZstdCompressor(level=9, write_checksum=True, write_content_size=True)


def _edge_windows(db, flush):
    # Keep today's partial windows visible through the original batch locators.
    today = datetime.now(CST).date().isoformat()
    pending = '''FROM batch b WHERE source='teo' AND path IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM edge_packed p WHERE p.tag=b.tag AND p.hash=b.hash)'''
    groups = db.execute(f'''SELECT stored_day,tag,count(*) {pending}
        GROUP BY stored_day,tag ORDER BY stored_day,tag''').fetchall()
    for stored, tag, count in groups:
        if not flush and stored == today:
            count -= count % EDGE_ARCHIVE_WINDOW
        for _ in range(0, count, EDGE_ARCHIVE_WINDOW):
            yield db.execute(f'''SELECT tag,hash,stored_day,path,compressed_hash {pending}
                AND stored_day=? AND tag=? ORDER BY hash LIMIT ?''',
                (stored, tag, EDGE_ARCHIVE_WINDOW)).fetchall()


def archive_edgeone(db, state, *, flush=True):
    """Compact received EO records into immutable CST event-day Zstandard segments.

    Call under the collector flock. Input batch hashes remain the replay keys;
    segment hashes verify the canonical JSON envelopes and complete vendor fields.
    """
    archive_gc(db, state)
    stats = dict(batches=0, records=0, unclassified=0, segments=0)
    compressor = None
    for pending in _edge_windows(db, flush):
        if compressor is None:
            compressor = _edge_compressor()
        buffers, segments, members, completed = {}, [], set(), []
        buffered = 0

        def write_segments():
            nonlocal buffered
            for (tag, domain, day, stored), bucket in buffers.items():
                raw = b''.join(bucket['lines'])
                digest = hashlib.sha256(raw).hexdigest()
                relative = edge_segment_path(domain, day, stored, digest, codec='zst').as_posix()
                data = _stage_edge_archive(db, state, relative, compressor.compress(raw), digest)
                segments.append((tag, digest, day, stored, relative, hashlib.sha256(data).hexdigest(),
                                 len(data), len(raw), len(bucket['lines'])))
                members.update((tag, batch_hash, digest) for batch_hash in bucket['batches'])
            buffers.clear()
            buffered = 0

        for tag, digest, stored, old_path, compressed_hash in pending:
            data = (state / old_path).read_bytes()
            if hashlib.sha256(data).hexdigest() != compressed_hash:
                raise ValueError(f'teo/{tag} compressed SHA-256 mismatch')
            raw = unpack(data)
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError(f'teo/{tag} SHA-256 mismatch')
            count = unknown = objects = 0
            for index, item in enumerate(edge_objects(raw)):
                objects += 1
                try:
                    if not isinstance(item, dict):
                        raise ValueError('Invalid JSON record')
                    stamp = datetime.fromisoformat(item['RequestTime'])
                    if stamp.utcoffset() is None:
                        raise ValueError('RequestTime requires a UTC offset')
                    day = stamp.astimezone(CST).date().isoformat()
                    domain = archive_domain(item.get('RequestHost'))
                    envelope = dict(_archive='edgeone-day-v1', batch_hash=digest,
                                    record_index=index, record=item)
                    line = (json.dumps(envelope, ensure_ascii=False, separators=(',', ':'),
                                       allow_nan=False) + '\n').encode('utf-8')
                    if len(line) > MAX_LOG:
                        raise ValueError('Archive record exceeds limit')
                except (KeyError, TypeError, ValueError, OverflowError, RecursionError, UnicodeError):
                    unknown += 1
                    continue
                if buffered and buffered + len(line) > EDGE_SEGMENT_RAW:
                    write_segments()
                bucket = buffers.setdefault((tag, domain, day, stored), dict(lines=[], batches=set()))
                bucket['lines'].append(line)
                bucket['batches'].add(digest)
                buffered += len(line)
                count += 1
            if not objects:
                unknown = 1
            quarantine = None
            if unknown:
                quarantine = unclassified_path(tag, stored, digest).as_posix()
                _stage_edge_archive(db, state, quarantine, data, digest)
            completed.append((tag, digest, old_path, quarantine, count, unknown))
        if buffers:
            write_segments()
        db.execute('BEGIN IMMEDIATE')
        with db:
            db.executemany('INSERT INTO edge_segment VALUES (?,?,?,?,?,?,?,?,?)', segments)
            db.executemany('INSERT INTO edge_member VALUES (?,?,?)', sorted(members))
            db.executemany('DELETE FROM archive_gc WHERE path=?', ((row[4],) for row in segments))
            for tag, digest, old_path, quarantine, count, unknown in completed:
                db.execute('INSERT INTO edge_packed VALUES (?,?,?,?,?)',
                           (tag, digest, count, unknown, datetime.now(CST).date().isoformat()))
                db.execute("UPDATE batch SET path=? WHERE source='teo' AND tag=? AND hash=?",
                           (quarantine, tag, digest))
                if quarantine:
                    db.execute('DELETE FROM archive_gc WHERE path=?', (quarantine,))
                if old_path != quarantine:
                    db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (old_path,))
        stats['batches'] += len(completed)
        stats['records'] += sum(row[4] for row in completed)
        stats['unclassified'] += sum(row[5] for row in completed)
        stats['segments'] += len(segments)
        archive_gc(db, state)
    return stats




def report(db, state):
    register_byte_sum(db)
    errors = daily_error_column(db)
    aggregates = ', '.join(f'logneko_sum_bytes({col})' if col in _BYTE_TOTALS
                           else f'SUM({errors if col == "errors" else col})' for col in COUNTERS)
    week = "date(day, '-' || ((CAST(strftime('%w',day) AS INTEGER)+6)%7) || ' days')"
    for name, period in [('daily', 'day'), ('weekly', week), ('monthly', "substr(day,1,7)")]:
        output = io.StringIO(newline='')
        writer = csv.writer(output)
        writer.writerow(['period', 'source', 'profile', 'host', *COUNTERS])
        writer.writerows(db.execute(f'''SELECT {period} AS period,source,profile,host,{aggregates}
                                        FROM daily GROUP BY period,source,profile,host
                                        ORDER BY period DESC,source,profile,host'''))
        save(state / 'reports' / f'{name}.csv', output.getvalue().encode())
    status = io.StringIO(newline='')
    writer = csv.writer(status)
    writer.writerow(['source', 'tag', 'batches', 'records', 'invalid', 'last_archive_day'])
    writer.writerows(db.execute('SELECT source, tag, COUNT(*), SUM(rows), SUM(invalid), MAX(stored_day) FROM batch GROUP BY source,tag'))
    save(state / 'reports' / 'ingest.csv', status.getvalue().encode())


def prune(db, state):
    cutoff = (datetime.now(CST).date() - timedelta(days=retention_days())).isoformat()
    with db:
        for source, tag, digest, relative in db.execute('SELECT source,tag,hash,path FROM batch WHERE stored_day<? AND path IS NOT NULL', (cutoff,)).fetchall():
            db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (relative,))
            if source == 'nginx' and relative.endswith('.log.zst'):
                db.execute('DELETE FROM nginx_frame WHERE path=?', (relative,))
            if source == 'qcloud':
                db.execute('''INSERT OR IGNORE INTO archive_gc SELECT path FROM qcloud_part
                              WHERE tag=? AND batch_hash=?''', (tag, digest))
                db.execute('DELETE FROM qcloud_part WHERE tag=? AND batch_hash=?', (tag, digest))
            db.execute('UPDATE batch SET path=NULL WHERE source=? AND tag=? AND hash=?', (source, tag, digest))
        for tag, digest, relative in db.execute('SELECT tag,hash,path FROM edge_segment WHERE stored_day<?', (cutoff,)).fetchall():
            db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (relative,))
            db.execute('DELETE FROM edge_member WHERE tag=? AND segment_hash=?', (tag, digest))
            db.execute('DELETE FROM edge_segment WHERE tag=? AND hash=?', (tag, digest))
        db.execute('DELETE FROM edge_seen WHERE day<?', (cutoff,))
        prune_storage(db)
    archive_gc(db, state)


