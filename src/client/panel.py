"""Domain grouping and terminal-cell formatting for the traffic viewer."""

import hashlib
import unicodedata
from dataclasses import dataclass

from shared.domains import root_domain




def _quantity(value, units, space):
    number = int(value)
    sign = '-' if number < 0 else ''
    magnitude = abs(number)
    if magnitude < 1000:
        return sign + str(magnitude) + (space + units[0] if units[0] else '')
    scaled, index = float(magnitude), 0
    while scaled >= 1000 and index + 1 < len(units):
        scaled /= 1000
        index += 1
    scaled = round(scaled, 1)
    if scaled >= 1000 and index + 1 < len(units):
        scaled /= 1000
        index += 1
    text = f'{scaled:.1f}'
    return sign + text + space + units[index]


def format_traffic(value):
    return _quantity(value, ('B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'), ' ')


def daily_traffic_columns(db):
    """Read-only column expressions; legacy daily rows contain outbound bytes only."""
    columns = {row[1] for row in db.execute('PRAGMA table_info(daily)')}
    if 'total_bytes' in columns:
        return 'total_bytes', 'request_bytes_known'
    return 'sent_bytes', '0'


def format_requests(value):
    return _quantity(value, ('', 'K', 'M', 'B', 'T', 'Q'), '')


def _clean(text):
    return ''.join(char if char.isprintable() else ' ' for char in str(text))


def _char_width(char):
    if unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in 'WF' else 1


def cell_width(text):
    return sum(_char_width(char) for char in _clean(text))


def fit_text(text, width, align='left'):
    width = max(0, int(width))
    clean = _clean(text)
    if cell_width(clean) > width:
        if not width:
            return ''
        chars, used = [], 0
        for char in clean:
            cells = _char_width(char)
            if used + cells > width - 1:
                break
            chars.append(char)
            used += cells
        clean = ''.join(chars) + '…'
    padding = ' ' * max(0, width - cell_width(clean))
    return padding + clean if align == 'right' else clean + padding


@dataclass(frozen=True, slots=True)
class SiteRow:
    source: str
    tag: str
    site: str
    requests: int
    total_bytes: int
    errors: int
    s5xx: int
    cache_hits: int = 0
    cache_requests: int = 0
    request_bytes_known: int = 0

    @property
    def traffic_lower_bound(self):
        return self.request_bytes_known < self.requests

    @property
    def traffic_text(self):
        return format_traffic(self.total_bytes)

    @property
    def hit_rate(self):
        return f'{self.cache_hits / self.cache_requests:.1%}' if self.cache_requests else '—'

    def as_raw(self):
        return self.source, self.tag, self.site


def site_rows(rows, error_counts=None, scope=None, error_mode='all', cache_counts=None):
    """Group roots or select all actual hosts within one exact registrable domain."""
    if error_mode not in ('all', 'err', '5xx'):
        raise ValueError('Invalid error filter')
    error_counts = error_counts or {}
    cache_counts = cache_counts or {}
    scope = root_domain(scope) if scope is not None else None
    grouped = {}
    for source, tag, host, requests, total, s4xx, s5xx, known in rows:
        name = str(host).strip().lower().rstrip('.')
        if not name:
            continue
        root = root_domain(name)
        if scope is not None and root != scope:
            continue
        site = root if scope is None else name
        key = source, tag, site
        values = grouped.setdefault(key, [0, 0, 0, 0, 0, 0, 0])
        error_count = error_counts.get((source, tag, host), s5xx)
        hits, cache_requests = cache_counts.get((source, tag, host), (0, 0))
        for index, value in enumerate((requests, total, error_count, s5xx, hits, cache_requests, known)):
            values[index] += int(value)
    result = [SiteRow(source, tag, site, *values) for (source, tag, site), values in grouped.items()
              if error_mode == 'all' or (values[2] > 0 if error_mode == 'err' else values[3] > 0)]
    result.sort(key=lambda row: (-row.total_bytes, -row.requests, row.site, row.source, row.tag))
    return result


def table_layout(width, rows):
    """Five columns with two-space gaps and one spare terminal cell."""
    budget = int(width) - 1
    if budget < 19:
        raise ValueError('The statistics table needs at least 20 terminal columns')
    data_widths = [max((cell_width(r.traffic_text) for r in rows), default=0),
                   max((cell_width(format_requests(r.requests)) for r in rows), default=0),
                   max((cell_width(r.hit_rate) for r in rows), default=0),
                   max((cell_width(format_requests(r.errors)) for r in rows), default=0)]
    metrics = [max(header, data) for header, data in zip((7, 8, 4, 3), data_widths)]
    minimums = [max(minimum, data) for minimum, data in zip((5, 4, 4, 3), data_widths)]
    while budget - sum(metrics) - 8 < 8:
        choices = [i for i in range(4) if metrics[i] > minimums[i]]
        if not choices:
            break
        index = max(choices, key=lambda i: metrics[i] - minimums[i])
        metrics[index] -= 1
    while budget - sum(metrics) - 8 < 1:
        index = max(range(4), key=metrics.__getitem__)
        metrics[index] -= 1
    return budget - sum(metrics) - 8, *metrics


def table_header(widths):
    return '  '.join(fit_text(value, width, 'left' if index == 0 else 'right')
                     for index, (value, width) in enumerate(zip(('Site', 'Traffic', 'Requests', 'Hit%', 'ERR'), widths)))


def table_line(row, widths):
    cells = (row.site, row.traffic_text, format_requests(row.requests), row.hit_rate,
             format_requests(row.errors))
    return '  '.join(fit_text(value, width, 'left' if index == 0 else 'right')
                     for index, (value, width) in enumerate(zip(cells, widths)))


def source_seed(name):
    return int.from_bytes(hashlib.sha256(str(name).casefold().encode('utf-8')).digest()[:8], 'big')
