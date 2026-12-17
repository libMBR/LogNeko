"""Conservative, read-only reconciliation of edge and origin observations."""

import hashlib
import json
import math
import zlib
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from shared.cdn import parse_line
from shared.archive import (CST, HOST, MAX_LOG, retention_days, archive_units, daily_error_column,
                     edge_archive_objects, edge_request_id, nginx_record, request_size, response_error,
                     response_millis)
from client.panel import daily_traffic_columns
from client.status import explicit_timeout

from shared.config import get_config, origin_nodes
from shared.storage import open_archive
CLOCK_SLOP = 2


def _uri(value, host, query=None):
    if not isinstance(value, str) or not value or value == '-':
        return ''
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc:
        if parsed.scheme not in ('http', 'https') or (parsed.hostname or '').lower().rstrip('.') != host:
            return ''
    path = parsed.path
    if not path.startswith('/'):
        return ''
    suffix = parsed.query
    if not suffix and isinstance(query, str) and query not in ('', '-'):
        suffix = query.removeprefix('?')
    return path + ('?' + suffix if suffix else '')


def _cache_status(value):
    return (value.strip().lower() or '-') if isinstance(value, str) else '-'


def _trace_key(request_id, host, method, uri, target, query=None):
    if (not isinstance(request_id, str) or request_id.strip() in ('', '-') or not uri
            or not isinstance(method, str) or method.strip() in ('', '-')):
        return None
    if '?' not in uri and (target.partition('#')[0].endswith('?') or query == '?'):
        uri += '?'
    return request_id, host.lower().rstrip('.'), method.strip().upper(), uri


def _edge_trace(fields, stamp, uri):
    key = _trace_key(fields.get('RequestID'), fields['RequestHost'], fields.get('RequestMethod'), uri,
                     fields.get('RequestUrl') or fields.get('RequestUrlPath'), fields.get('RequestUrlQueryString'))
    if key is not None and stamp.utcoffset() is not None:
        for name in ('EdgeEndTime', 'LogTime'):
            try:
                end = datetime.fromisoformat(fields.get(name, ''))
                if end.utcoffset() is not None and end >= stamp:
                    return key, (stamp.timestamp() - CLOCK_SLOP, end.timestamp() + CLOCK_SLOP)
            except (TypeError, ValueError, OverflowError):
                continue
    return None


def _within(origin, edge):
    return edge[0] <= origin[0] and origin[1] <= edge[1]


@dataclass(slots=True)
class _Event:
    uid: tuple
    source: str
    tag: str
    stamp: datetime
    host: str
    status: int
    size: int
    method: str
    uri: str
    ua: str = ''
    request_id: str = ''
    origin: str = ''
    origin_status: int = -1
    end: datetime | None = None
    duration: float = -1
    trace: tuple | None = None
    reference: tuple | None = None
    error: bool = False
    cache: str = '-'
    elapsed_ms: float | None = None
    request_bytes: int | None = None
    fields: dict | None = None
    cache_hit: bool = False
    timed_out: bool = False

    def fingerprint(self):
        node = self.origin if self.source == 'teo' else self.tag
        status = self.origin_status if self.source == 'teo' else self.status
        if (not node or not self.uri or not isinstance(self.method, str) or self.method in ('', '-')
                or not isinstance(self.ua, str) or self.ua in ('', '-')):
            return None
        values = (node, self.host, self.method, self.uri, self.ua, status)
        return hashlib.sha256(json.dumps(values, ensure_ascii=False).encode()).digest()


def _event(item, source, tag, digest, index, hosts, *, with_trace=False, with_duration=False,
           with_request_size=False, with_fields=False):
    uid = (source, tag, digest, index)
    if source == 'teo':
        if not isinstance(item, dict) or item.get('RequestHost') == '-':
            return None
        if item.get('ClientIP') == '0.0.0.0' and item.get('RequestHost') == 'www.tencent.com':
            return None
        host = item['RequestHost']
        if not isinstance(host, str) or host.lower().rstrip('.') not in hosts:
            return None
        stamp = datetime.fromisoformat(item['RequestTime'])
        request_id = edge_request_id(item)
        websocket = item.get('RequestProtocol') == 'WebSocket'
        result = _Event(uid, source, tag, stamp, host, int(item['EdgeResponseStatusCode']),
                        int(item['EdgeResponseBytes']), item.get('RequestMethod') or '-', '',
                        item.get('RequestUA') or '', request_id, cache=_cache_status(item.get('EdgeCacheStatus')),
                        cache_hit=item.get('EdgeCacheStatus') == 'hit')
        result.timed_out = explicit_timeout(source, item)
        result.error = response_error(source, result.status, item)
        if with_fields:
            result.fields = item
        if with_duration:
            result.elapsed_ms = response_millis(source, item)
        if with_request_size:
            result.request_bytes = request_size(source, item)
        if isinstance(host, str):
            result.uri = _uri(item.get('RequestUrl') or item.get('RequestUrlPath'),
                              host.lower().rstrip('.'), item.get('RequestUrlQueryString'))
        if with_trace:
            result.trace = _edge_trace(item, stamp, result.uri)
        # A non-hit alone does not establish that an origin request occurred.
        try:
            status = int(item.get('OriginResponseStatusCode', -1))
            end = datetime.fromisoformat(item.get('EdgeEndTime', ''))
            origin = origin_nodes().get(str(item.get('OriginIP', '')).lower().strip('[]'), '')
            if (not websocket and result.cache != 'hit' and 100 <= status <= 599
                    and end.utcoffset() is not None and stamp.utcoffset() is not None and end >= stamp):
                result.origin, result.origin_status, result.end = origin, status, end
        except (TypeError, ValueError):
            pass
        return result
    if source == 'nginx':
        parsed = nginx_record(item, hosts, with_time=True)
        if parsed is None:
            return None
        record, stamp = parsed
        host = record['host']
        result = _Event(uid, source, tag, stamp, host, int(record['status']),
                        int(record['bytes_sent']), record['request_method'],
                        _uri(record['request_uri'], host.lower().rstrip('.')), record['http_user_agent'],
                        cache=_cache_status(record.get('upstream_cache_status')))
        result.error = response_error(source, result.status)
        if with_fields:
            if not item.lstrip().startswith(b'{'):
                record['Raw record'] = item.decode('utf-8', 'replace').rstrip('\r\n')
            result.fields = record
        if with_duration:
            result.elapsed_ms = response_millis(source, record)
        if with_request_size:
            result.request_bytes = request_size(source, record)
        if with_trace:
            try:
                duration = float(record['request_time'])
                if math.isfinite(duration) and duration >= 0:
                    result.duration = duration
            except ValueError:
                pass
        if with_trace and get_config()['nodes'].get(tag, {}).get('origin_addresses'):
            key = _trace_key(record['eo_log_uuid'], host, result.method, result.uri, record['request_uri'])
            if key is not None:
                end = stamp.timestamp()
                result.trace = key, (end - max(0, result.duration), end)
        return result
    row = parse_line(item, with_request=True)
    if row is not None:
        stamp, host, size, status, _, hit, method, uri = row
        return _Event(uid, source, tag, stamp, host, status, size, method, _uri(uri, host),
                      error=response_error(source, status), cache='hit' if hit else 'miss', cache_hit=bool(hit),
                      fields={'Raw record': item.decode('utf-8', 'replace').rstrip('\r\n')} if with_fields else None)
    return None


class MergedView:
    """One SQLite snapshot, reconciled against its retained immutable archives.

    Source statistics stay intact. Only unique edge/origin candidate pairs remove
    an origin observation from this view; missing or ambiguous evidence is kept.
    """

    def __init__(self, db, state, dates, host, errors):
        self.state, self.dates, self.errors = state, dates, errors
        self._host = host.lower()
        self.rows, self.done, self.merged, self.files, self.failures = [], False, 0, 0, 0
        self.records_parsed = 0
        self.error_totals = {}
        self.cache_counts = {}
        self._excluded = set()
        self._correlations = {}
        self._edge_aliases = {}
        self._trace_groups = {}
        self._trace_refs = {}
        db.execute('SAVEPOINT logneko_merge_snapshot')
        try:
            self._error_column = daily_error_column(db)
            traffic_column, known_column = daily_traffic_columns(db)
            self._daily = db.execute(f'''SELECT day,source,tag,host,requests,sent_bytes,s4xx,s5xx,
                {self._error_column},cache_hits,{traffic_column}-sent_bytes,{known_column}
                FROM daily WHERE day BETWEEN ? AND ? AND instr(host,?)>0''',
                (dates[0].isoformat(), dates[1].isoformat(), self._host)).fetchall()
            self._batches = archive_units(db, dates)
            self._byte_accounted = None
            if traffic_column == 'total_bytes' and db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='byte_accounted'").fetchone():
                self._byte_accounted = set(db.execute('''SELECT tag,hash FROM batch
                    JOIN byte_accounted USING (source,tag,hash)
                    WHERE source='nginx' AND stored_day BETWEEN ? AND ? AND path IS NOT NULL''',
                    ((dates[0] - timedelta(days=1)).isoformat(),
                     (dates[1] + timedelta(days=retention_days())).isoformat())))
        finally:
            db.execute('RELEASE logneko_merge_snapshot')
        self._scope = {(day, source, tag, domain) for day, source, tag, domain, *_ in self._daily}
        edge_hosts = {domain for _, source, _, domain, *_ in self._daily if source == 'teo'}
        nginx_hosts = {domain for _, source, _, domain, *_ in self._daily if source == 'nginx'}
        self._overlap_hosts = edge_hosts & nginx_hosts
        streams = {(source, tag) for _, source, tag, _, *_ in self._daily}
        self._batches = [batch for batch in self._batches if batch[:2] in streams]
        self._merge_streams = {(source, tag) for _, source, tag, domain, *_ in self._daily
                               if domain in self._overlap_hosts}

    def _events(self, batch, hosts, *, with_trace=False, with_duration=False, with_request_size=False,
                with_fields=False):
        source, tag, digest, stored, path = batch
        receipt = datetime.fromisoformat(stored).date()
        with open_archive(self.state, path) as stream:
            if source == 'teo':
                raw = stream.read(MAX_LOG + 1)
                if len(raw) > MAX_LOG:
                    raise ValueError('Archive exceeds size limit')
                items = edge_archive_objects(raw, path)
            else:
                items = stream
            indexed = source == 'nginx' and hasattr(stream, 'seek_record')
            remaining = MAX_LOG
            for index, item in enumerate(items):
                if index % 256 == 0:
                    yield None
                if isinstance(item, bytes):
                    if len(item) > remaining:
                        raise ValueError('Archive exceeds size limit')
                    if not indexed:
                        remaining -= len(item)
                try:
                    event = _event(item, source, tag, digest, index, hosts,
                                   with_trace=with_trace, with_duration=with_duration,
                                   with_request_size=with_request_size, with_fields=with_fields)
                    if (event is None or not isinstance(event.host, str) or not HOST.fullmatch(event.host)
                            or event.stamp.utcoffset() is None or not 0 <= event.size <= 2**63 - 1
                            or not 0 <= event.status <= 599):
                        continue
                    event.stamp = event.stamp.astimezone(CST)
                    event.host = event.host.lower().rstrip('.')
                    day = event.stamp.date()
                    if (not receipt - timedelta(days=retention_days()) <= day <= receipt + timedelta(days=1)
                            or not self.dates[0] <= day <= self.dates[1]
                            or (day.isoformat(), source, tag, event.host) not in self._scope):
                        continue
                    yield event
                except (KeyError, UnicodeError, ValueError, TypeError, OverflowError):
                    continue

    def scan(self):
        edges, origins, seen = defaultdict(list), defaultdict(list), set()
        edge_traces, origin_traces = defaultdict(dict), defaultdict(dict)
        if self._overlap_hosts:
            for source in ('teo', 'nginx'):
                for batch in self._batches:
                    if batch[0] != source or batch[:2] not in self._merge_streams:
                        continue
                    self.files += 1
                    try:
                        for event in self._events(batch, self._overlap_hosts, with_trace=True,
                                                  with_request_size=source == 'nginx'):
                            if event is None:
                                yield None
                                continue
                            self.records_parsed += 1
                            if event.request_id:
                                identity = (event.tag, event.request_id)
                                if identity in seen:
                                    continue
                                seen.add(identity)
                            if event.host not in self._overlap_hosts:
                                continue
                            if event.trace is not None:
                                key, bounds = event.trace
                                if source == 'teo' or key in edge_traces:
                                    event.reference = (event.source, event.tag, batch[4], event.uid[3])
                                    traces = edge_traces if source == 'teo' else origin_traces
                                    traces[key][event.reference] = bounds
                            fingerprint = event.fingerprint()
                            if source == 'teo' and fingerprint and event.origin and event.end:
                                if event.reference is None:
                                    event.reference = (event.source, event.tag, batch[4], event.uid[3])
                                edges[fingerprint].append(event)
                            elif source == 'nginx' and fingerprint in edges and event.duration >= 0:
                                if event.reference is None:
                                    event.reference = (event.source, event.tag, batch[4], event.uid[3])
                                origins[fingerprint].append(event)
                    except (OSError, EOFError, ValueError, zlib.error):
                        self.failures += 1
                    yield None
        # Keep only keys observed on both sides; resolve time windows on selection.
        for key, trace_origins in origin_traces.items():
            trace_edges = edge_traces[key]
            self._trace_groups[key] = trace_edges, trace_origins
            for refs in (trace_edges, trace_origins):
                for ref in refs:
                    self._trace_refs[ref] = key
            yield None
        # An unread archive could contain another candidate. Preserve all rows.
        adjustments = defaultdict(lambda: [0] * 9)
        if not self.failures:
            for fingerprint, observations in edges.items():
                candidates = sorted(origins.get(fingerprint, ()), key=lambda event: event.stamp)
                times = [event.stamp.timestamp() for event in candidates]
                pairs, degree = [], defaultdict(int)
                for edge in observations:
                    end, start = edge.end.timestamp(), edge.stamp.timestamp()
                    lo, hi = bisect_left(times, end - CLOCK_SLOP), bisect_right(times, end + CLOCK_SLOP)
                    matches = []
                    for i in range(lo, hi):
                        origin_start = times[i] - candidates[i].duration
                        if start - CLOCK_SLOP <= origin_start <= end + CLOCK_SLOP:
                            matches.append(i)
                            degree[i] += 1
                        if (i - lo) % 256 == 0:
                            yield None
                    if len(matches) == 1:
                        pairs.append((edge, matches[0]))
                    yield None
                for edge, i in pairs:
                    if degree[i] != 1:
                        continue
                    event = candidates[i]
                    self._excluded.add(event.uid)
                    self._correlations[edge.reference] = event.reference
                    self._correlations[event.reference] = edge.reference
                    if edge.trace is not None:
                        self._edge_aliases[(edge.tag, edge.trace)] = event.reference
                    self.merged += 1
                    values = adjustments[(event.stamp.date().isoformat(), event.source, event.tag, event.host)]
                    for j, value in enumerate((1, event.size, event.status // 100 == 4, event.status // 100 == 5,
                                               event.error if self._error_column == 'errors' else event.status // 100 == 5)):
                        values[j] += value
                    if event.request_bytes is not None:
                        tag_hash = event.tag, event.uid[2]
                        offset = 5 if self._byte_accounted and tag_hash in self._byte_accounted else 7
                        values[offset] += event.request_bytes
                        values[offset + 1] += 1
        totals = defaultdict(lambda: [0] * 6)
        cache_counts = defaultdict(lambda: [0, 0])
        for day, source, tag, host, requests, sent, s4xx, s5xx, errors, hits, inbound, known in self._daily:
            correction = adjustments.get((day, source, tag, host))
            if correction is not None:
                (removed, removed_sent, removed_4xx, removed_5xx, removed_errors,
                 removed_inbound, removed_known, possible_inbound, possible_known) = correction
                if known == requests:
                    # Complete bucket coverage proves all logged sizes were included.
                    removed_inbound += possible_inbound
                    removed_known += possible_known
                elif self._byte_accounted is None:
                    # In a partially covered snapshot without provenance, only the bytes and
                    # covered requests that could not belong to a removed row are guaranteed.
                    inbound -= min(inbound, possible_inbound)
                    removed_known += possible_known
                sent -= min(sent, removed_sent)
                inbound -= min(inbound, removed_inbound)
                requests -= removed
                known = min(requests, max(0, known - removed_known))
                s4xx -= removed_4xx
                s5xx -= removed_5xx
                errors -= removed_errors
            values = totals[host]
            for i, value in enumerate((requests, sent + inbound, s4xx, s5xx, errors, known)):
                values[i] += value
            if source in ('teo', 'qcloud'):
                cache_counts[host][0] += hits
                cache_counts[host][1] += requests
        self.error_totals = {host: counts[4] for host, counts in totals.items()}
        self.cache_counts = {('merged', 'all', host): tuple(counts) for host, counts in cache_counts.items()}
        self.rows = [('merged', 'all', host, *counts[:4], counts[5]) for host, counts in totals.items()
                     if not self.errors or counts[3] > 0]
        self.rows.sort(key=lambda row: (-row[6 if self.errors else 3], row[2]))
        self.done = True

    def related_references(self, reference, fields=None):
        """Return (locator, basis) links from a completed scan, without reading archives.

        Supply the original EO field dict for a locator omitted by rebatch deduplication.
        """
        if not self.done:
            return []
        source, tag, path, index = reference
        ref = source, tag, str(path).replace('\\', '/'), index
        key = self._trace_refs.get(ref)
        correlation = self._correlations.get(ref)
        alias_trace = None
        if key is None and correlation is None and source == 'teo' and isinstance(fields, dict):
            try:
                host = fields['RequestHost'].lower().rstrip('.')
                uri = _uri(fields.get('RequestUrl') or fields.get('RequestUrlPath'), host,
                           fields.get('RequestUrlQueryString'))
                alias_trace = _edge_trace(fields, datetime.fromisoformat(fields['RequestTime']), uri)
            except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
                pass
            if alias_trace is not None:
                key = alias_trace[0]
                correlation = self._edge_aliases.get((tag, alias_trace))

        related = {}
        group = self._trace_groups.get(key)
        if group is not None:
            edges, origins = group
            if source == 'teo':
                windows = (alias_trace[1] if alias_trace is not None else edges[ref],)
            else:
                windows = []
                for edge_ref, bounds in edges.items():
                    if _within(origins[ref], bounds):
                        windows.append(bounds)
                        related[edge_ref] = 'EO request ID'
            if windows:
                for origin_ref, bounds in origins.items():
                    if origin_ref != ref and any(_within(bounds, window) for window in windows):
                        related[origin_ref] = 'EO request ID'
        if correlation is not None:
            related.setdefault(correlation, 'Request correlation')
        return list(related.items())

    def details(self, host, errors, *, with_reference=False, error_only=False, with_cache=False,
                with_duration=False, with_request_size=False, with_timeout=False):
        seen = set()
        for batch in self._batches:
            try:
                for event in self._events(batch, {host}, with_duration=with_duration,
                                          with_request_size=with_request_size):
                    if event is None:
                        yield None
                        continue
                    if event.request_id:
                        identity = (event.tag, event.request_id)
                        if identity in seen:
                            continue
                        seen.add(identity)
                    if (event.host != host or event.uid in self._excluded or (errors and event.status // 100 != 5)
                            or (error_only and not event.error)):
                        continue
                    path = event.uri.split('?', 1)[0].split('#', 1)[0] or '-'
                    result = (event.stamp, event.status, event.size, event.method, path, event.source, event.tag)
                    if with_cache:
                        result = (*result, event.cache)
                    if with_duration:
                        result = (*result, event.elapsed_ms)
                    if with_request_size:
                        result = (*result, event.request_bytes)
                    if with_timeout:
                        result = (*result, event.timed_out)
                    if with_reference:
                        result = (*result, (event.source, event.tag, batch[4], event.uid[3]))
                    yield result
            except (OSError, EOFError, ValueError, zlib.error):
                # Keep the error visible alongside the summary's scan status.
                self.failures += 1
            yield None
