"""Read-only LogNeko dashboard summaries and recent requests."""

from contextlib import closing
from dataclasses import dataclass
from datetime import date, datetime
import hashlib
import heapq
import ipaddress
from pathlib import Path
import re
import zlib
from urllib.parse import quote, urlsplit

import shared.cdn as classic_cdn
import shared.archive as traffic
from shared.storage import archive_mtime_ns, open_archive
from client.panel import daily_traffic_columns

_SECOND_TOKEN = re.compile(rb'[ \t]*[^ \t\r\n]+[ \t]+([^ \t\r\n]+)')


@dataclass(frozen=True, slots=True)
class DashboardStats:
    total_bytes: int
    requests: int
    cache_hits: int
    cache_requests: int
    errors: int
    daily_bytes: tuple[tuple[date, int], ...]
    top_hosts: tuple[tuple[str, int, bool], ...]
    error_lower_bound: bool = False
    request_bytes_known: int = 0

    @property
    def traffic_lower_bound(self):
        return self.request_bytes_known < self.requests


@dataclass(frozen=True, slots=True)
class RecentRequest:
    stamp: datetime
    host: str
    status: int
    method: str
    path: str
    client_ip: str = '-'
    source: str = ''
    source_tag: str = ''
    timed_out: bool = False

    @property
    def url(self) -> str:
        if not self.path.startswith('/') or not traffic.HOST.fullmatch(self.host):
            return '-'
        host = self.host
        if host.count(':') > 1 and not host.startswith('['):
            host = f'[{host}]'
        base = f'https://{host}'
        try:
            authority = urlsplit(base)
            if not authority.hostname:
                return '-'
            _ = authority.port  # Validate an explicit port before displaying the authority.
        except ValueError:
            return '-'
        return base + quote(self.path, safe="/%:@!$&'()*+,;=")


@dataclass(slots=True)
class ScanProgress:
    records_parsed: int = 0
    files: int = 0
    failures: int = 0


def _date(value):
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(value)


def _bounds(dates):
    return _date(dates[0]), _date(dates[1])


def load_dashboard(db, dates):
    """Aggregate the selected period from the daily SQL snapshot."""
    first, last = _bounds(dates)
    start, end = first.isoformat(), last.isoformat()
    db.execute('SAVEPOINT logneko_dashboard_snapshot')
    try:
        errors = traffic.daily_error_column(db)
        traffic_column, known_column = daily_traffic_columns(db)
        totals = db.execute(f'''SELECT COALESCE(SUM({traffic_column}),0), COALESCE(SUM(requests),0),
                COALESCE(SUM(CASE WHEN source IN ('teo','qcloud') THEN cache_hits ELSE 0 END),0),
                COALESCE(SUM(CASE WHEN source IN ('teo','qcloud') THEN requests ELSE 0 END),0),
                COALESCE(SUM({errors}),0), COALESCE(SUM({known_column}),0)
            FROM daily WHERE day BETWEEN ? AND ?''', (start, end)).fetchone()
        daily = db.execute(f'''SELECT day, SUM({traffic_column}) FROM daily
            WHERE day BETWEEN ? AND ? GROUP BY day ORDER BY day''', (start, end)).fetchall()
        hosts = db.execute(f'''SELECT host, SUM({traffic_column}) AS bytes, SUM({known_column}) < SUM(requests) FROM daily
            WHERE day BETWEEN ? AND ? GROUP BY host
            ORDER BY bytes DESC, host COLLATE BINARY ASC''', (start, end)).fetchall()
        incomplete = bool(traffic.error_gap_count(db, (first, last)))
    finally:
        db.execute('RELEASE logneko_dashboard_snapshot')
    return DashboardStats(*map(int, totals[:5]),
                          tuple((_date(day), int(size)) for day, size in daily),
                          tuple((host, int(size), bool(gap)) for host, size, gap in hosts), incomplete, int(totals[5]))


def traffic_series(dates, daily_bytes, columns):
    """Sum sparse daily traffic into contiguous, near-equal-duration buckets."""
    first, last = _bounds(dates)
    if columns <= 0 or last < first:
        return ()
    day_count = (last - first).days + 1
    bucket_count = min(int(columns), day_count)
    buckets = [0] * bucket_count
    for day, size in daily_bytes:
        offset = (_date(day) - first).days
        if 0 <= offset < day_count:
            buckets[offset * bucket_count // day_count] += int(size)
    return tuple(buckets)


def _within(stamp, first, last):
    if stamp.utcoffset() is None:
        return False
    try:
        day = stamp.astimezone(traffic.CST).date()
    except (OverflowError, ValueError):
        return False
    return first <= day <= last


def _masked_ip(value):
    if isinstance(value, bytes):
        value = value.decode('ascii', 'replace')
    elif not isinstance(value, str):
        return '-'
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return '-'
    number = int(address)
    if address.version == 4:
        return f'{number >> 24}.{number >> 16 & 255}.x.x'
    return f'{number >> 112:x}:{number >> 96 & 65535:x}::'


def _request_path(value):
    if not isinstance(value, str) or not value:
        return '-'
    target = value.partition('?')[0].partition('#')[0]
    if not target.isprintable() or '\\' in target:
        return '-'
    if target.startswith('/'):
        return target
    try:
        parts = urlsplit(target)
    except ValueError:
        return '-'
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        return '-'
    return parts.path or '/'


def _request(source, tag, item, first, last):
    client_ip = None
    timed_out = False
    if source == 'teo':
        if not isinstance(item, dict) or traffic._edge_check(item):
            return None
        try:
            stamp = datetime.fromisoformat(item['RequestTime'])
            status_value = item['EdgeResponseStatusCode']
            if isinstance(status_value, bool):
                return None
            status = int(status_value)
            host = item['RequestHost']
            if (not isinstance(host, str) or not traffic.HOST.fullmatch(host)
                    or not 0 <= status <= 599 or not _within(stamp, first, last)):
                return None
            method = item.get('RequestMethod')
            target = item.get('RequestUrl') or item.get('RequestUrlPath')
            client_ip = item.get('ClientIP')
            timed_out = traffic.response_error('teo', 200, item)
        except (KeyError, TypeError, ValueError, OverflowError):
            return None
    elif source == 'nginx':
        parsed = traffic.nginx_record(item, with_time=True)
        if parsed is None:
            return None
        row, stamp = parsed
        status = int(row['status'])
        host = row['host']
        if not _within(stamp, first, last):
            return None
        method, target = row.get('request_method'), row.get('request_uri')
        client_ip = row.get('remote_addr')
        if 'schema' not in row:
            # The legacy parser validates the line but doesn't retain remote_addr.
            match = traffic.NGINX.match(item)
            client_ip = _SECOND_TOKEN.match(item, match.end(4))[1]
    elif source == 'qcloud':
        row = classic_cdn.parse_line(item, with_request=True)
        if row is None:
            return None
        stamp, host, _, status, _, _, method, target = row
        if not _within(stamp, first, last):
            return None
        client_ip = _SECOND_TOKEN.match(item)[1]
    else:
        return None
    try:
        host = host.lower().rstrip('.')
        if not host or not traffic.HOST.fullmatch(host):
            return None
        stamp = stamp.astimezone(traffic.CST)
    except (AttributeError, OverflowError, ValueError):
        return None
    return RecentRequest(stamp, host, status,
                         method if isinstance(method, str) and method else '-',
                         _request_path(target), _masked_ip(client_ip), source, tag, timed_out)


def _archive_records(state, source, digest, path, *, with_envelope=False):
    """Verify the content digest and bound indexed Nginx reads per record."""
    if source == 'teo':
        if traffic.EDGE_DAY_NAME.fullmatch(Path(path).name):
            content_hash = hashlib.sha256()
            total = 0
            with open_archive(state, path) as stream:
                while True:
                    line = stream.readline(traffic.MAX_LOG - total + 1)
                    if not line:
                        break
                    total += len(line)
                    if total > traffic.MAX_LOG:
                        raise ValueError('Archive exceeds the size limit')
                    content_hash.update(line)
                    for envelope in traffic._edge_archive_envelopes(line):
                        yield envelope if with_envelope else envelope['record']
            expected = traffic.EDGE_DAY_NAME.fullmatch(Path(path).name)[1]
            if content_hash.hexdigest() != expected:
                raise ValueError('EdgeOne day archive SHA-256 mismatch')
            return
        with open_archive(state, path) as stream:
            raw = stream.read(traffic.MAX_LOG + 1)
        if len(raw) > traffic.MAX_LOG:
            raise ValueError('Archive exceeds the size limit')
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError('Archive content hash mismatch')
        yield from traffic.edge_archive_objects(raw, path)
        return

    content_hash = hashlib.sha256()
    with open_archive(state, path) as stream:
        indexed = source == 'nginx' and hasattr(stream, 'seek_record')
        remaining = traffic.MAX_LOG
        while line := stream.readline(remaining + 1):
            if len(line) > remaining:
                raise ValueError('Archive exceeds the size limit')
            if not indexed:
                remaining -= len(line)
            content_hash.update(line)
            yield line
    if content_hash.hexdigest() != digest:
        raise ValueError('Archive content hash mismatch')


def _append_recent(heap, request, index, limit):
    key = (request.stamp, index)
    entry = (key, request)
    if len(heap) < limit:
        heapq.heappush(heap, entry)
    elif key > heap[0][0]:
        heapq.heapreplace(heap, entry)


def recent_requests(db, state, dates, limit=6, *, progress=None):
    """Yield recent requests in receipt order, updating attempted scan work."""
    if progress is None:
        progress = ScanProgress()
    if limit <= 0:
        return
    first, last = _bounds(dates)
    if last < first:
        return
    state = Path(state)

    units = traffic.archive_units(db, dates, include_empty=False)
    units.sort(key=lambda unit: unit[3], reverse=True)
    yielded = 0
    start = 0
    while start < len(units):
        stored_day = units[start][3]
        end = start + 1
        while end < len(units) and units[end][3] == stored_day:
            end += 1

        candidates = []
        for index in range(start, end):
            if (index - start) % 32 == 0:
                yield None
            source, tag, digest, _, path = units[index]
            try:
                modified = archive_mtime_ns(state, path)
            except (OSError, TypeError, ValueError):
                progress.files += 1
                progress.failures += 1
                continue
            candidates.append((-modified, source, tag, digest, path))
        candidates.sort()

        for archive_index, (_, source, tag, digest, path) in enumerate(candidates):
            if archive_index % 8 == 0:
                yield None
            recent = []
            remaining = limit - yielded
            progress.files += 1
            try:
                with closing(_archive_records(state, source, digest, path)) as records:
                    for index, item in enumerate(records):
                        progress.records_parsed += 1
                        request = _request(source, tag, item, first, last)
                        if request is not None:
                            _append_recent(recent, request, index, remaining)
                        if index % 256 == 0:
                            yield None
            except (OSError, EOFError, ValueError, TypeError, KeyError, UnicodeError,
                    OverflowError, RecursionError, zlib.error):
                progress.failures += 1
                continue
            recent.sort(key=lambda entry: entry[0], reverse=True)
            for _, request in recent:
                yield request
                yielded += 1
                if yielded >= limit:
                    return
            yield None
        start = end


__all__ = ('DashboardStats', 'RecentRequest', 'ScanProgress', 'load_dashboard', 'traffic_series', 'recent_requests')
