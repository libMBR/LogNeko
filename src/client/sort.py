"""Stable in-memory ordering for Log summaries and archived request rows."""

from dataclasses import dataclass
from fractions import Fraction
from math import inf


@dataclass(frozen=True, slots=True)
class SortOrder:
    field: str
    descending: bool


SITE_SORTS = (('traffic', 'Traffic', True), ('requests', 'Requests', True),
              ('hit_rate', 'Hit%', True), ('errors', 'Errors', True), ('site', 'Site', False))
REQUEST_SORTS = (('time', 'Timestamp', True), ('code', 'Code', True), ('cache', 'Cache', False),
                 ('size', 'Size', True), ('duration', 'Time', True),
                 ('method', 'Method', False), ('path', 'Path', False))

DEFAULT_SITE_ORDER = SortOrder('traffic', True)
DEFAULT_REQUEST_ORDER = SortOrder('time', True)


def sort_sites(rows, order):
    if order.field == 'hit_rate':
        missing = -inf if order.descending else inf
        key = lambda row: Fraction(row.cache_hits, row.cache_requests) if row.cache_requests else missing
    else:
        attribute = {'traffic': 'total_bytes', 'requests': 'requests', 'errors': 'errors', 'site': 'site'}[order.field]
        key = (lambda row: row.site.casefold()) if order.field == 'site' else lambda row: getattr(row, attribute)
    rows.sort(key=key, reverse=order.descending)


def sort_requests(rows, order):
    index = {'time': 0, 'code': 1, 'cache': 2, 'size': 3, 'duration': 4, 'method': 5, 'path': 6}[order.field]
    if order.field == 'size':
        def key(entry):
            row = entry[0]
            value = row[index]
            partial = len(row) > 8 and row[8]
            return value is None, partial, (0 if value is None else -value if order.descending else value)

        rows.sort(key=key)
        return
    if order.field == 'duration':
        missing = -inf if order.descending else inf
        key = lambda entry: entry[0][index] if entry[0][index] is not None else missing
    elif order.field in ('cache', 'method', 'path'):
        missing = '' if order.descending else chr(0x10ffff)
        key = lambda entry: entry[0][index].casefold() if entry[0][index] not in ('', '-') else missing
    else:
        key = lambda entry: entry[0][index]
    rows.sort(key=key, reverse=order.descending)
