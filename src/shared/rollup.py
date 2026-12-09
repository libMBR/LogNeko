"""Ingest-time distributions for accepted traffic observations."""

from collections import Counter
from heapq import heapify, heappop, heappush
from ipaddress import ip_address
import json
import re
from urllib.parse import urlsplit

import shared.cdn as classic_cdn
RANK_KEYS = ('status', 'protocol', 'method', 'cache_state', 'source', 'country', 'isp', 'asn', 'tls',
             'ip_version', 'ip', 'scheme', 'ua', 'full_path')
BOUNDED_MODES = frozenset(('ip', 'ua', 'full_path'))
TOP_CAPACITY = 512
_MAX_LABEL_BYTES = 2048
_CHUNK = 4096
_PROTOCOL = re.compile(r'HTTP/[0-9](?:\.[0-9])?')
_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_CACHE = re.compile(r'[a-zA-Z][a-zA-Z_-]*')
_COUNTRY = re.compile(r'[A-Za-z]{2}')
_TLS = re.compile(r'(TLS|SSL)V?[ _-]*([0-9])(?:[._]([0-9]))?', re.I)
_SURROGATE = re.compile(r'[\ud800-\udfff]')
_SECOND_TOKEN = re.compile(rb'[^ \t\r\n]+[ \t]+([^ \t\r\n]+)')


def _text(value):
    if (not isinstance(value, str) or value in ('', '-') or len(value) > _MAX_LABEL_BYTES
            or _SURROGATE.search(value)):
        return None
    if len(value) > _MAX_LABEL_BYTES // 4 and len(value.encode('utf-8')) > _MAX_LABEL_BYTES:
        return None
    return value


def _address(value):
    if isinstance(value, bytes):
        value = value.decode('ascii', 'replace')
    if isinstance(value, str):
        try:
            address = ip_address(value.strip().partition('%')[0])
            return (address.ipv4_mapped or address) if address.version == 6 else address
        except ValueError:
            pass
    return None


def _asn(value):
    if isinstance(value, str):
        value = value.strip().upper().removeprefix('AS')
        if not value.isascii() or not value.isdecimal() or len(value) > 10:
            return None
        value = int(value)
    if type(value) is int and 0 < value <= 4294967295:
        return f'AS{value}'
    return None


def _tls(value):
    match = _TLS.fullmatch(value.strip()) if isinstance(value, str) else None
    return f'{match[1].upper()} {match[2]}.{match[3] or "0"}' if match else None


def _cdn_text(value):
    if value.startswith(b'"'):
        try:
            return json.loads(value)
        except ValueError:
            value = value[1:-1]
    return value.decode('utf-8', 'replace')


def _full_path(host, target, query=None):
    if not isinstance(target, str) or target in ('', '-'):
        return None
    if not target or len(target) > _MAX_LABEL_BYTES:
        return None
    if target[:8].lower().startswith(('http://', 'https://')):
        try:
            parts = urlsplit(target)
        except ValueError:
            return None
        if not parts.hostname:
            return None
        target = (parts.path or '/') + ('?' + parts.query if '?' in target else '') + (
            '#' + parts.fragment if '#' in target else '')
    path, fragment, suffix = target.partition('#')
    if isinstance(query, str) and query not in ('', '-') and '?' not in path:
        target = path + '?' + query.removeprefix('?') + fragment + suffix
    separator = '' if target.startswith('/') else ' '
    return _text(host + separator + target)


def _protocol(value):
    if isinstance(value, bytes):
        value = value.decode('ascii', 'replace')
    if not isinstance(value, str):
        return None
    value = value.upper()
    if value == 'WEBSOCKET':
        return 'WebSocket'
    if _PROTOCOL.fullmatch(value):
        return value.removesuffix('.0') if value in ('HTTP/2.0', 'HTTP/3.0') else value
    return None


def rank_labels(source, item, parsed=None):
    """Extract labels in RANK_KEYS order from an already validated request.

    For nginx, item is the normalized dict, including any legacy remote_addr and
    server_protocol. For classic CDN it is the original line, and for EdgeOne it
    is the vendor object. Parsed is the optional ingest summary tuple.
    """
    country = isp = asn = tls = scheme = query = None
    if source == 'teo':
        host, status = (parsed[1], parsed[3]) if parsed is not None else (
            item['RequestHost'], int(item['EdgeResponseStatusCode']))
        method, protocol, cache = item.get('RequestMethod'), item.get('RequestProtocol'), item.get('EdgeCacheStatus')
        country, isp, asn = item.get('ClientRegion'), item.get('ClientISP'), item.get('ClientASN')
        tls, client_ip, scheme = item.get('RequestSSLProtocol'), item.get('ClientIP'), item.get('RequestScheme')
        ua = item.get('RequestUA')
        target = item.get('RequestUrl') or item.get('RequestUrlPath')
        query = item.get('RequestUrlQueryString')
    elif source == 'nginx':
        host, status = (parsed[1], parsed[3]) if parsed is not None else (item['host'], int(item['status']))
        method, protocol, cache = item['request_method'], item.get('server_protocol'), item.get('upstream_cache_status')
        client_ip, ua = item.get('remote_addr'), item.get('http_user_agent')
        tls, scheme, target = item.get('ssl_protocol'), item.get('scheme'), item.get('request_uri')
    else:
        match = classic_cdn.ROW.fullmatch(item)
        host, status = (parsed[1], parsed[3]) if parsed is not None else (match[2].decode('ascii'), int(match[5]))
        cache = match[8].decode('ascii')
        method = match[7].decode('ascii', 'replace')
        protocol = item[match.end(7):match.start(8)].strip()
        if protocol.upper() in (b'HTTP', b'HTTPS'):
            scheme, protocol = protocol.decode('ascii'), None
        client_ip = _SECOND_TOKEN.match(item)[1]
        target, ua = _cdn_text(match[3]), _cdn_text(match[6])
    address = _address(client_ip)
    return (
        str(status), _protocol(protocol),
        method if (isinstance(method, str) and method != '-' and len(method) <= _MAX_LABEL_BYTES
                   and _METHOD.fullmatch(method)) else None,
        cache.lower() if (isinstance(cache, str) and len(cache) <= _MAX_LABEL_BYTES
                          and _CACHE.fullmatch(cache)) else None,
        source, country.upper() if isinstance(country, str) and _COUNTRY.fullmatch(country) else None,
        _text(isp), _asn(asn), _tls(tls),
        f'IPv{address.version}' if address is not None else None,
        str(address) if address is not None else None,
        scheme.upper() if isinstance(scheme, str) and scheme.lower() in ('http', 'https') else None,
        _text(ua), _full_path(host.lower().rstrip('.'), target, query),
    )


def init_rollups(db):
    """Create rollup tables in the caller's transaction."""
    db.execute('''CREATE TABLE IF NOT EXISTS rank_coverage (
        day TEXT, source TEXT, tag TEXT, requests INTEGER NOT NULL,
        PRIMARY KEY (day, source, tag)
    ) WITHOUT ROWID''')
    db.execute('''CREATE TABLE IF NOT EXISTS rank_counts (
        mode TEXT, day TEXT, source TEXT, tag TEXT, label TEXT, n INTEGER NOT NULL, error INTEGER NOT NULL,
        PRIMARY KEY (mode, day, source, tag, label)
    ) WITHOUT ROWID''')
    db.execute('''CREATE TABLE IF NOT EXISTS rank_samples (
        mode TEXT, day TEXT, source TEXT, tag TEXT, known INTEGER NOT NULL, omitted INTEGER NOT NULL,
        PRIMARY KEY (mode, day, source, tag)
    ) WITHOUT ROWID''')


_ADD_EXACT = '''INSERT INTO rank_counts VALUES (?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n'''
_SET = '''INSERT INTO rank_counts VALUES (?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET n=excluded.n,error=excluded.error'''
_SAMPLES = '''INSERT INTO rank_samples VALUES (?,?,?,?,?,?) ON CONFLICT DO UPDATE SET
    known=known+excluded.known,omitted=excluded.omitted'''
_EXACT_FIELDS = tuple((i, key) for i, key in enumerate(RANK_KEYS) if key not in BOUNDED_MODES)
_TOP_FIELDS = tuple((i, key) for i, key in enumerate(RANK_KEYS) if key in BOUNDED_MODES)


class _Top:
    """Space-Saving: a retained label has frequency in [n-error, n]."""

    def __init__(self, db, scope):
        self.entries = {label: (n, error) for label, n, error in db.execute('''SELECT label,n,error
            FROM rank_counts WHERE (mode,day,source,tag)=(?,?,?,?)''', scope)}
        self.existing = frozenset(self.entries)
        self.heap = []
        self.dirty = set()
        self.known = 0
        prior = db.execute('SELECT omitted FROM rank_samples WHERE (mode,day,source,tag)=(?,?,?,?)', scope).fetchone()
        self.omitted = prior[0] if prior else 0

    def add(self, label):
        self.known += 1
        self.dirty.add(label)
        existing = self.entries.get(label)
        if existing is not None:
            n, error = existing
            self.entries[label] = n + 1, error
        elif len(self.entries) < TOP_CAPACITY:
            # A bucket expanded from a smaller sketch may have seen this label before.
            self.entries[label] = self.omitted + 1, self.omitted
        else:
            if not self.heap:
                self.heap = [(n, name) for name, (n, _) in self.entries.items()]
                heapify(self.heap)
            # Hits only increase the count. Refresh a stale heap key when it reaches the minimum.
            while True:
                n, victim = heappop(self.heap)
                current = self.entries[victim][0]
                if n == current:
                    break
                heappush(self.heap, (current, victim))
            del self.entries[victim]
            self.dirty.discard(victim)
            self.omitted = max(self.omitted, n)
            self.entries[label] = self.omitted + 1, self.omitted
            heappush(self.heap, (self.omitted + 1, label))

    def save(self, db, scope):
        db.executemany('DELETE FROM rank_counts WHERE (mode,day,source,tag,label)=(?,?,?,?,?)',
                       ((*scope, label) for label in self.existing - self.entries.keys()))
        db.executemany(_SET, ((*scope, label, *self.entries[label]) for label in self.dirty))
        db.execute(_SAMPLES, (*scope, self.known, self.omitted))


def _flush_exact(db, source, tag, counts):
    known = Counter()

    def rows():
        for (mode, day, label), n in counts.items():
            known[mode, day] += n
            yield mode, day, source, tag, label, n, 0

    db.executemany(_ADD_EXACT, rows())
    db.executemany(_SAMPLES, ((mode, day, source, tag, n, 0) for (mode, day), n in known.items()))
    counts.clear()


def record_rollup(db, source, tag, observations):
    """Consume (event day, labels) for accepted rows in the ingest transaction."""
    indexed = Counter()
    exact = Counter()
    top = {}
    for i, (day, labels) in enumerate(observations, 1):
        indexed[day] += 1
        for field, mode in _EXACT_FIELDS:
            label = labels[field]
            if label is not None:
                exact[mode, day, label] += 1
        for field, mode in _TOP_FIELDS:
            label = labels[field]
            if label is not None:
                key = mode, day
                sketch = top.get(key)
                if sketch is None:
                    sketch = top[key] = _Top(db, (mode, day, source, tag))
                sketch.add(label)
        if i % _CHUNK == 0:
            _flush_exact(db, source, tag, exact)
    if exact:
        _flush_exact(db, source, tag, exact)
    for (mode, day), sketch in top.items():
        sketch.save(db, (mode, day, source, tag))
    db.executemany('''INSERT INTO rank_coverage VALUES (?,?,?,?)
        ON CONFLICT DO UPDATE SET requests=requests+excluded.requests''',
        ((day, source, tag, n) for day, n in indexed.items()))
