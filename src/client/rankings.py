"""Dashboard rankings over daily totals and indexed observations."""

from dataclasses import dataclass
from typing import NamedTuple

import shared.archive as traffic
from client.dashboard import _bounds
from client.panel import daily_traffic_columns
from shared.rollup import BOUNDED_MODES, RANK_KEYS


@dataclass(frozen=True, slots=True)
class RankMode:
    key: str
    title: str
    unit: str
    raw: bool
    basis: str

    @property
    def bounded(self):
        return self.key in BOUNDED_MODES


RANK_MODES = (
    RankMode('bytes', 'Hosts by Traffic', 'bytes', False, 'Daily totals · inbound + outbound'),
    RankMode('requests', 'Hosts by requests', 'count', False, 'Daily totals · all sources'),
    RankMode('errors', 'Hosts by ERR count', 'count', False, 'Daily totals · serious errors'),
    RankMode('error_rate', 'Hosts by ERR rate', 'percent', False, 'Daily totals · errors / requests · any volume'),
    RankMode('cache_hits', 'Hosts by cache hits', 'count', False, 'Daily totals · EdgeOne and CDN'),
    RankMode('hit_rate', 'Hosts by cache hit rate', 'percent', False, 'Daily totals · hits / EdgeOne and CDN requests'),
    RankMode('status', 'HTTP status', 'count', True, 'Daily rollups · observed response status'),
    RankMode('protocol', 'Request protocol', 'count', True, 'Daily rollups · known protocols'),
    RankMode('method', 'HTTP method', 'count', True, 'Daily rollups · known methods'),
    RankMode('cache_state', 'Cache state', 'count', True, 'Daily rollups · reported cache states'),
    RankMode('source', 'Source', 'count', True, 'Daily rollups · source observations'),
    RankMode('country', 'Client country/region', 'count', True, 'Daily rollups · known EdgeOne country codes'),
    RankMode('isp', 'ISP', 'count', True, 'Daily rollups · reported EdgeOne client ISP'),
    RankMode('asn', 'ASN', 'count', True, 'Daily rollups · reported EdgeOne client ASN'),
    RankMode('tls', 'SSL/TLS Version', 'count', True, 'Daily rollups · reported client TLS version'),
    RankMode('ip_version', 'IPv4/IPv6', 'count', True, 'Daily rollups · validated client address family'),
    RankMode('ip', 'IP', 'count', True, 'Bounded daily Top · canonical client IP'),
    RankMode('scheme', 'HTTP/HTTPS', 'count', True, 'Daily rollups · explicitly recorded request scheme'),
    RankMode('ua', 'UA', 'count', True, 'Bounded daily Top · recorded User-Agent'),
    RankMode('full_path', 'Full Path', 'count', True, 'Host and complete target/query · bounded daily Top'),
)


class RankCoverage(NamedTuple):
    """Known values, indexed requests, all requests, and the unseen label upper bound."""

    known: int
    indexed: int
    total: int
    omitted: int


class RankBound(NamedTuple):
    """A label and inclusive bounds on its count among indexed observations."""

    label: str
    lower: int
    upper: int


_DAILY_COUNT = 'SELECT COALESCE(SUM(requests),0) FROM daily WHERE day BETWEEN ? AND ?'
_CACHE_REQUESTS = "SUM(CASE WHEN source IN ('teo','qcloud') THEN requests ELSE 0 END)"
_CACHE_HITS = "SUM(CASE WHEN source IN ('teo','qcloud') THEN cache_hits ELSE 0 END)"
_LOWER = '''SELECT label,SUM(n-error) AS lower FROM rank_counts
    WHERE mode=? AND day BETWEEN ? AND ? GROUP BY label ORDER BY lower DESC,label'''
# Every scope that omitted a candidate adds at most that scope's omitted bound.
# Replace it with the candidate's own estimate in scopes where it survived.
_BOUNDED = '''SELECT c.label,SUM(c.n-c.error) AS lower,
        SUM(c.n-s.omitted) + (SELECT COALESCE(SUM(omitted),0) FROM rank_samples
            WHERE mode=? AND day BETWEEN ? AND ?) AS upper
    FROM rank_counts c JOIN rank_samples s USING (mode,day,source,tag)
    WHERE c.mode=? AND c.day BETWEEN ? AND ? GROUP BY c.label ORDER BY lower DESC,c.label'''


def _limit(sql, params, limit):
    return (sql, params) if limit is None else (sql + ' LIMIT ?', (*params, limit))


def _key(mode):
    return mode.key if isinstance(mode, RankMode) else mode


class RankingView:
    """Read rankings by event day without opening archives or retaining a read transaction."""

    def __init__(self, db, dates):
        self._db = db
        self._period = tuple(day.isoformat() for day in _bounds(dates))
        self._has_rollups = db.execute('''SELECT 1 FROM sqlite_master
            WHERE type='table' AND name='rank_coverage' ''').fetchone() is not None

    def _hosts(self, key, limit):
        if key == 'bytes':
            traffic.register_byte_sum(self._db)
            column, _ = daily_traffic_columns(self._db)
            value, having, order = f'logneko_sum_bytes({column})', '', 'length(n) DESC,n DESC,host'
        elif key == 'requests':
            value, having, order = 'SUM(requests)', '', 'n DESC,host'
        elif key == 'errors':
            value, having, order = f'SUM({traffic.daily_error_column(self._db)})', 'HAVING n>0', 'n DESC,host'
        elif key == 'error_rate':
            errors = traffic.daily_error_column(self._db)
            value, having, order = f'100.0*SUM({errors})/SUM(requests)', 'HAVING SUM(requests)>0', 'n DESC,host'
        elif key == 'cache_hits':
            value, having, order = _CACHE_HITS, 'HAVING n>0', 'n DESC,host'
        elif key == 'hit_rate':
            value, having, order = f'100.0*{_CACHE_HITS}/{_CACHE_REQUESTS}', f'HAVING {_CACHE_REQUESTS}>0', 'n DESC,host'
        else:
            return ()
        sql = f'''SELECT host,{value} AS n FROM daily WHERE day BETWEEN ? AND ?
            GROUP BY host {having} ORDER BY {order}'''
        rows = self._db.execute(*_limit(sql, self._period, limit))
        return tuple((host, int(n)) for host, n in rows) if key == 'bytes' else tuple(rows)

    def rows(self, mode, *, limit=None):
        key = _key(mode)
        if limit is not None and limit <= 0:
            return ()
        if key in RANK_KEYS:
            if not self._has_rollups:
                return ()
            return tuple(self._db.execute(*_limit(_LOWER, (key, *self._period), limit)))
        return self._hosts(key, limit)

    def bounds(self, mode, *, limit=None):
        """Order indexed labels by descending lower bound, then by label."""
        key = _key(mode)
        if not self._has_rollups or key not in RANK_KEYS or (limit is not None and limit <= 0):
            return ()
        params = key, *self._period
        if key in BOUNDED_MODES:
            return tuple(RankBound(*row) for row in self._db.execute(*_limit(_BOUNDED, params + params, limit)))
        return tuple(RankBound(label, n, n) for label, n in self._db.execute(*_limit(_LOWER, params, limit)))

    def coverage(self, mode):
        if not self._has_rollups:
            total, = self._db.execute(_DAILY_COUNT, self._period).fetchone()
            return RankCoverage(0, 0, total, 0)
        sql = f'''SELECT COALESCE(SUM(known),0),
            (SELECT COALESCE(SUM(requests),0) FROM rank_coverage WHERE day BETWEEN ? AND ?),
            ({_DAILY_COUNT}), COALESCE(SUM(omitted),0)
            FROM rank_samples WHERE mode=? AND day BETWEEN ? AND ?'''
        return RankCoverage(*self._db.execute(sql, (*self._period, *self._period, _key(mode), *self._period)).fetchone())

    def samples(self, mode):
        """Count indexed observations with a known value for this dimension."""
        if not self._has_rollups:
            return 0
        return self._db.execute('''SELECT COALESCE(SUM(known),0) FROM rank_samples
            WHERE mode=? AND day BETWEEN ? AND ?''', (_key(mode), *self._period)).fetchone()[0]


def load_sql_rankings(db, dates):
    """Rank exact hosts from one daily snapshot; each rate uses its own denominator."""
    db.execute('SAVEPOINT logneko_rankings_sql')
    try:
        view = RankingView(db, dates)
        return {mode.key: view.rows(mode) for mode in RANK_MODES if not mode.raw}
    finally:
        db.execute('RELEASE logneko_rankings_sql')
