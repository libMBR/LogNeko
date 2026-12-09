"""Compile advanced request filters against a single archived observation."""

from __future__ import annotations

import json
import re
import signal
import sys
import threading
import time
from dataclasses import dataclass, replace
from datetime import date, datetime, time as clock_time, timedelta, timezone
from decimal import Decimal, DecimalException
from http import HTTPStatus
from ipaddress import ip_address, ip_network
from typing import Callable
from urllib.parse import urlsplit

from shared.archive import CST
from client.detail import field_label, field_sections, field_text


class FilterError(ValueError):
    """A filter could not be compiled or safely evaluated."""


@dataclass(frozen=True, slots=True)
class Rule:
    field: str
    operator: str
    values: tuple[str, ...]
    negated: bool = False


@dataclass(frozen=True, slots=True)
class Group:
    kind: str
    children: tuple[Rule | Group, ...]
    negated: bool = False


_SOURCE_LABELS = {'teo': 'EdgeOne', 'nginx': 'Nginx', 'qcloud': 'CDN'}
_META_FIELDS = ('Source', 'Node/feed', 'Archive', 'Archive record')
_META_RESERVED = ('Fields', 'Related logs')
OPERATORS = (
    ('Regex', 'regex'), ('Contains', 'contains'), ('Does not contain', 'not_contains'),
    ('Is', 'is'), ('Is not', 'is_not'), ('Greater than', 'gt'), ('Less than', 'lt'),
    ('Exists', 'exists'), ('Does not exist', 'not_exists'), ('IP in CIDR', 'cidr'),
    ('Starts with', 'starts_with'), ('Ends with', 'ends_with'),
    ('Date from', 'date_from'), ('Date to', 'date_to'),
)
_OPERATOR_LABELS = {key: label.lower() for label, key in OPERATORS} | {'regex': 'matches regex'}
_EXISTENCE = ('exists', 'not_exists')
_NUMERIC = ('gt', 'lt')
_DATES = ('date_from', 'date_to')
_TYPED = (*_NUMERIC, *_DATES, 'cidr')
_NODE_FIELDS = ('meta:Node/feed', 'nginx:node')
_MAX_DEPTH = 16
_MAX_RULES = 128
_MAX_PATTERN = 512
_MAX_REGEX_TEXT = 8192
_REGEX_SECONDS = 0.05
_HAS_REGEX_TIMER = sys.implementation.name == 'cpython' and all(
    hasattr(signal, name) for name in ('setitimer', 'pthread_sigmask', 'ITIMER_REAL', 'SIGALRM'))
_MISSING = object()


@dataclass(frozen=True, slots=True)
class FieldSpec:
    id: str
    source: str
    key: str
    section: str
    label: str
    choices: tuple[tuple[str, str], ...] = ()
    aliases: dict[str, tuple[str, ...]] | None = None

    @property
    def title(self):
        name = _SOURCE_LABELS.get(self.source)
        title = f'{self.section} · {self.label}'
        return f'{name} · {title}' if name else title


def _same_choices(values):
    return tuple((value, value) for value in values.split())


_METHODS = _same_choices('GET HEAD POST PUT PATCH DELETE OPTIONS CONNECT TRACE')
_SCHEMES = _same_choices('http https')
_PROTOCOLS = _same_choices('HTTP/1.0 HTTP/1.1 HTTP/2.0 HTTP/3.0 HTTP/2 HTTP/3')
_STATUSES = tuple((f'{status.value} {status.phrase}', str(status.value)) for status in HTTPStatus)
_TLS_VERSIONS = (('SSL', '3.0'), ('TLS', '1'), ('TLS', '1.0'), ('TLS', '1.1'),
                 ('TLS', '1.2'), ('TLS', '1.3'))
_NGINX_TLS = tuple((f'{family} {version}', f'{family}v{version}') for family, version in _TLS_VERSIONS)
_EDGEONE_TLS = tuple((f'{family} {version}', f'{family}{version}') for family, version in _TLS_VERSIONS)
_FLAGS = (('Yes', 'true'), ('No', 'false'), ('1', '1'), ('0', '0'))
_CHOICES = {
    'RequestMethod': _METHODS, 'request_method': _METHODS,
    'RequestScheme': _same_choices('HTTP HTTPS http https'), 'scheme': _SCHEMES,
    'RequestProtocol': _PROTOCOLS, 'server_protocol': _PROTOCOLS,
    'RequestSSLProtocol': _EDGEONE_TLS, 'OriginSSLProtocol': _EDGEONE_TLS,
    'ssl_protocol': _NGINX_TLS + (('—', '-'),),
    'EdgeResponseStatusCode': _STATUSES, 'OriginResponseStatusCode': _STATUSES,
    'status': _STATUSES, 'upstream_status': _STATUSES + (('—', '-'),),
    'EdgeCacheStatus': _same_choices('hit miss dynamic bypass expired stale updating revalidated'),
    'upstream_cache_status': _same_choices('HIT MISS BYPASS EXPIRED STALE UPDATING REVALIDATED') + (('—', '-'),),
    'request_completion': (('Complete', 'OK'), ('Incomplete', '')),
    **dict.fromkeys(('EdgeFunctionSubrequest', 'BotClassAttacker', 'BotClassProxy', 'BotClassScanner',
                     'BotClassAccountTakeOver', 'BotClassMaliciousBot'), _FLAGS),
}


def _field(source, key, section, label, choices=()):
    return FieldSpec(f'{source}:{key}', source, key, section, label, choices)


def _shared(key, section, label, edgeone, nginx, choices=()):
    return FieldSpec(f'shared:{key}', 'shared', key, section, label, choices,
                     {'teo': edgeone, 'nginx': nginx})


# Each pair describes the same field of the selected observation, not a lookup
# into related logs. Cache and TLS report the observing hop; logged is not start time.
SHARED_FIELDS = {spec.key: spec for spec in (
    _shared('host', 'Request', 'Host', ('RequestHost',), ('host', 'http_host')),
    _shared('method', 'Request', 'Method', ('RequestMethod',), ('request_method',), _METHODS),
    _shared('uri', 'Request', 'Target URI', ('RequestUrl', 'RequestUrlPath'), ('request_uri',)),
    _shared('user_agent', 'Request', 'User Agent', ('RequestUA',), ('http_user_agent',)),
    _shared('referer', 'Request', 'Referer', ('RequestReferer',), ('http_referer',)),
    _shared('protocol', 'Request', 'Protocol', ('RequestProtocol',), ('server_protocol',),
            _same_choices('HTTP/1.0 HTTP/1.1 HTTP/2 HTTP/3')),
    _shared('scheme', 'Request', 'Scheme', ('RequestScheme',), ('scheme',), _SCHEMES),
    _shared('tls', 'Request', 'SSL/TLS', ('RequestSSLProtocol',), ('ssl_protocol',),
            tuple((f'{family} {version}', f'{family}v{version}') for family, version in _TLS_VERSIONS
                  if version != '1')),
    _shared('request_size', 'Request', 'Request Size', ('RequestBytes',), ('request_length',)),
    _shared('client_ip', 'Client', 'Client IP', ('ClientIP',), ('remote_addr',)),
    _shared('client_port', 'Client', 'Client Port', ('ClientPort',), ('remote_port',)),
    _shared('status', 'Response', 'Status', ('EdgeResponseStatusCode',), ('status',), _STATUSES),
    _shared('response_size', 'Response', 'Response Size', ('EdgeResponseBytes',), ('bytes_sent',)),
    _shared('response_body', 'Response', 'Response Body Size', ('EdgeResponseBodyBytes',), ('body_bytes_sent',)),
    _shared('duration', 'Response', 'Duration (ms)', ('EdgeResponseTime',), ('request_time',)),
    _shared('cache', 'Response', 'Cache', ('EdgeCacheStatus',), ('upstream_cache_status',),
            _CHOICES['EdgeCacheStatus']),
    _shared('logged', 'General', 'Logged', ('LogTime',), ('msec', 'time_iso8601')),
    _shared('eo_id', 'General', 'EdgeOne ID', ('RequestID',), ('eo_log_uuid',)),
)}


_FIELDS = (
    *SHARED_FIELDS.values(),
    *(_field('meta', key, 'Archive', 'Path' if key == 'Archive' else key,
             tuple((label, source) for source, label in _SOURCE_LABELS.items()) if key == 'Source' else ())
      for key in _META_FIELDS),
    *(_field(source, key, section, label, _CHOICES.get(key, ())) for source in _SOURCE_LABELS
      for section, aliases in field_sections(source) for key, label in aliases),
    *(_field(source, 'Raw record', 'Other', 'Raw Record') for source in ('nginx', 'qcloud')),
)
_FIELDS_BY_ID = {field.id: field for field in _FIELDS}


def field_catalog(nodes=()):
    """Return known Parsed fields with the available node/feed tags."""
    choices = tuple((node, node) for node in sorted(set(nodes)))
    if not choices:
        return _FIELDS
    return tuple(replace(field, choices=choices) if field.id in _NODE_FIELDS else field for field in _FIELDS)


def custom_field(source, key):
    """Address an exact archive key even when it is not in the schema."""
    if not isinstance(source, str) or (source != 'meta' and source not in _SOURCE_LABELS):
        raise FilterError(f'Unknown filter field source: {source!r}')
    if not isinstance(key, str) or not key.strip() or (source == 'meta' and key in _META_RESERVED):
        raise FilterError('Choose an archive field name')
    known = _FIELDS_BY_ID.get(f'{source}:{key}')
    if known is not None:
        return known
    return _field(source, key, 'Archive' if source == 'meta' else 'Other', field_label(key))


def _field_for_id(field_id):
    if not isinstance(field_id, str) or ':' not in field_id:
        raise FilterError(f'Invalid filter field: {field_id!r}')
    source, key = field_id.split(':', 1)
    if source == 'shared':
        spec = SHARED_FIELDS.get(key)
        if spec is None:
            raise FilterError(f'Unknown shared filter field: {key!r}')
        return spec
    return custom_field(source, key)


def describe_node(node):
    """Describe an editor node on one line."""
    prefix = 'NOT ' if node.negated else ''
    if isinstance(node, Group):
        count = len(node.children)
        return f'{prefix}{node.kind} · {count} condition{"s" if count != 1 else ""}' if count else 'No filter'
    spec = _field_for_id(node.field)
    operator = _OPERATOR_LABELS[node.operator]
    labels = dict((value, label) for label, value in spec.choices) if node.operator != 'regex' else {}
    values = ', '.join(json.dumps(labels.get(value, value), ensure_ascii=False) for value in node.values)
    return f'{prefix}{spec.title} {operator}' + (f' {values}' if values else '')


def _regex_timeout(*_):
    raise FilterError('Regex exceeded its time limit')


def _regex_search(pattern, text):
    if len(text) > _MAX_REGEX_TEXT:
        raise FilterError(f'Regex input exceeds {_MAX_REGEX_TEXT} characters')
    # CPython checks pending signals while backtracking; only the main thread runs handlers.
    if (not _HAS_REGEX_TIMER or threading.current_thread() is not threading.main_thread()
            or signal.SIGALRM in signal.pthread_sigmask(signal.SIG_BLOCK, ())):
        raise FilterError('Bounded regex matching requires the main thread with a POSIX timer')
    previous_handler = signal.getsignal(signal.SIGALRM)
    if previous_handler is None:
        raise FilterError('Bounded regex matching cannot restore the existing alarm handler')
    started = time.monotonic()
    delay, interval = signal.setitimer(signal.ITIMER_REAL, 0)
    try:
        signal.signal(signal.SIGALRM, _regex_timeout)
        try:
            deadline = time.monotonic() + _REGEX_SECONDS
            signal.setitimer(signal.ITIMER_REAL, _REGEX_SECONDS)
            matched = pattern.search(text) is not None
            if time.monotonic() >= deadline:
                _regex_timeout()
            return matched
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        signal.signal(signal.SIGALRM, previous_handler)
        if delay:
            signal.setitimer(signal.ITIMER_REAL, max(1e-6, delay - (time.monotonic() - started)), interval)


_NUMBER = re.compile(r'[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?')
_DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
_TIMESTAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}')
_CLOCK = re.compile(r'[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,6})?)?')
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_INTEGER_FIELDS = ('client_port', 'status', 'request_size', 'response_size', 'response_body')
_SHARED_NUMBERS = (*_INTEGER_FIELDS, 'duration')


def _number(value):
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if type(value) in (int, float):
        try:
            value = Decimal(str(value))
        except (ValueError, DecimalException):
            return None
    elif isinstance(value, str) and _NUMBER.fullmatch(value.strip()):
        try:
            value = Decimal(value.strip())
        except DecimalException:
            return None
    else:
        return None
    return value if value.is_finite() else None


def _stamp(value, *, end=False):
    if not isinstance(value, str):
        return None
    value = value.strip()
    try:
        if _DATE.fullmatch(value):
            return datetime.combine(date.fromisoformat(value), clock_time.max if end else clock_time.min, CST)
        if _TIMESTAMP.match(value):
            stamp = datetime.fromisoformat(value)
            return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=CST)
    except (ValueError, OverflowError):
        pass
    return None

def _clock(value):
    if isinstance(value, str) and _CLOCK.fullmatch(value.strip()):
        try:
            return clock_time.fromisoformat(value.strip())
        except ValueError:
            return None
    stamp = value if isinstance(value, datetime) else _stamp(value)
    if stamp is not None:
        try:
            return stamp.astimezone(CST).time()
        except OverflowError:
            pass
    return None


def _log_stamp(key, value):
    if key != 'msec':
        return _stamp(value)
    match = re.fullmatch(r'([0-9]{1,12})(?:\.([0-9]{1,6}))?', str(value))
    if match:
        try:
            return _EPOCH + timedelta(seconds=int(match[1]), microseconds=int((match[2] or '').ljust(6, '0')))
        except OverflowError:
            pass
    return None


def _populated(value):
    return value is not _MISSING and value is not None and value != '-'


def _host(value):
    if value.startswith('['):
        name, close, port = value.partition(']')
        if close and (not port or (port.startswith(':') and port[1:].isdigit())):
            return name[1:].lower()
    if value.count(':') == 1 and value.rpartition(':')[2].isdigit():
        value = value.rpartition(':')[0]
    return value.lower().rstrip('.')


def _target(value, fields, source):
    if value.lower().startswith(('http://', 'https://')):
        try:
            url = urlsplit(value)
        except ValueError:
            return value
        host = fields.get('RequestHost') if source == 'teo' else fields.get('host') or fields.get('http_host')
        if isinstance(host, str) and url.hostname and _host(url.hostname) == _host(host) and not url.fragment:
            value = (url.path or '/') + ('?' + url.query if '?' in value else '')
    if source == 'teo' and value.startswith('/') and '?' not in value:
        query = fields.get('RequestUrlQueryString')
        if isinstance(query, str) and query not in ('', '-'):
            value += '?' + query.removeprefix('?')
    return value


def _ip(value):
    if isinstance(value, str):
        value = value.strip()
        if value.startswith('[') and value.endswith(']'):
            value = value[1:-1]
        try:
            return ip_address(value)
        except ValueError:
            pass
    return None


def _canonical(spec, source, key, value, fields):
    name = spec.key
    if name in _SHARED_NUMBERS:
        number = _number(value)
        if number is None or number < 0:
            return None
        if name in _INTEGER_FIELDS:
            return number if number == number.to_integral_value() else None
        if source == 'nginx':
            sign, digits, exponent = number.as_tuple()
            try:
                return Decimal((sign, digits, exponent + 3))
            except (ValueError, DecimalException):
                return None
        return number
    if name == 'logged':
        return _log_stamp(key, value)
    if not isinstance(value, str):
        return value
    if name == 'host':
        return _host(value)
    if name == 'uri':
        return _target(value, fields, source)
    if name in ('cache', 'scheme'):
        return value.strip().lower()
    if name == 'protocol':
        protocol = value.upper()
        if protocol in ('HTTP/2.0', 'HTTP/3.0'):
            return protocol[:-2]
        return protocol if protocol.startswith('HTTP/') else value
    if name == 'tls':
        match = re.fullmatch(r'(TLS|SSL)[V ]?([0-9]+(?:\.[0-9]+)?)', value.strip().upper())
        if match:
            family, version = match.groups()
            return f'{family}v{version if "." in version else version + ".0"}'
    if name == 'client_ip':
        address = _ip(value)
        if address is not None:
            return str(address)
    return value


def _shared_value(spec, source, fields):
    for key in spec.aliases.get(source, ()):
        value = fields.get(key, _MISSING)
        # The legacy Nginx parser emits an empty precise timestamp placeholder.
        if _populated(value) and (spec.key != 'logged' or value != ''):
            canonical = _canonical(spec, source, key, value, fields)
            if canonical is not None:
                return key, value, canonical
    return None


def _raw_text(value):
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def _canonical_text(value):
    if isinstance(value, datetime):
        try:
            value = value.astimezone(CST)
        except OverflowError:
            pass
        return value.isoformat(sep=' ')
    if isinstance(value, Decimal):
        # Avoid expanding arbitrary exponents in malformed archived input.
        if not value:
            return '0'
        if -100 <= value.adjusted() <= 100:
            text = format(value, 'f')
            return text.rstrip('0').rstrip('.') if '.' in text else text
        return str(value)
    return _raw_text(value)


def _shared_display(spec, source, key, text):
    if spec.key == 'duration':
        return text + ' ms'
    if spec.key == 'logged':
        return field_text('teo', 'LogTime', text)
    if spec.key in ('status', 'request_size', 'response_size', 'response_body', 'tls'):
        return field_text(source, key, text)
    return text


def _shared_texts(spec, source, key, raw, canonical):
    text = _canonical_text(canonical)
    yield text
    raw_text = _raw_text(raw)
    if raw_text != text:
        yield raw_text
    display = _shared_display(spec, source, key, text)
    if display != text and display != raw_text:
        yield display
    if spec.key != 'duration':
        parsed = field_text(source, key, raw)
        if parsed not in (text, raw_text, display):
            yield parsed


def shared_field_values(spec, source, fields):
    """Return distinct canonical, raw and display text variants, or () when unavailable."""
    selected = _shared_value(spec, source, fields)
    return tuple(_shared_texts(spec, source, *selected)) if selected is not None else ()


def shared_field_display(spec, source, fields):
    """Return the shared Detail value, or None when unavailable."""
    selected = _shared_value(spec, source, fields)
    if selected is None:
        return None
    key, _, canonical = selected
    return _shared_display(spec, source, key, _canonical_text(canonical))


def _match_text(operator, values):
    if operator == 'regex':
        if len(values) != 1:
            raise FilterError('Regex takes one pattern')
        pattern = values[0]
        if len(pattern) > _MAX_PATTERN:
            raise FilterError(f'Regex pattern exceeds {_MAX_PATTERN} characters')
        try:
            regex = re.compile(pattern)
        except (re.error, OverflowError, RecursionError) as exc:
            raise FilterError(f'Invalid regex: {exc}') from exc
        return lambda text: _regex_search(regex, text)
    if operator in ('is', 'is_not'):
        return frozenset(values).__contains__
    if operator == 'starts_with':
        return lambda text: text.startswith(values)
    if operator == 'ends_with':
        return lambda text: text.endswith(values)
    return lambda text: any(value in text for value in values)


def _typed_matcher(operator, values):
    if operator in _NUMERIC:
        operands = tuple(map(_number, values))
        if None in operands:
            raise FilterError('Enter a finite number')
        if operator == 'gt':
            cutoff = min(operands)
            return lambda value: (number := _number(value)) is not None and number > cutoff
        cutoff = max(operands)
        return lambda value: (number := _number(value)) is not None and number < cutoff
    if operator == 'cidr':
        try:
            networks = tuple(ip_network(value.strip(), strict=False) for value in values)
        except ValueError as exc:
            raise FilterError(f'Invalid IP network: {exc}') from exc
        return lambda value: (address := _ip(value)) is not None and any(address in network for network in networks)
    end = operator == 'date_to'
    clocks = tuple(bool(_CLOCK.fullmatch(value.strip())) for value in values)
    if any(clocks):
        if not all(clocks):
            raise FilterError('Use clock times or full dates consistently')
        times = tuple(_clock(value) for value in values)
        if None in times:
            raise FilterError('Enter a valid HH:MM or HH:MM:SS time')
        cutoff = max(times) if end else min(times)
        return lambda value: (actual := _clock(value)) is not None and (actual <= cutoff if end else actual >= cutoff)
    operands = tuple(_stamp(value, end=end) for value in values)
    if None in operands:
        raise FilterError('Enter a date (YYYY-MM-DD) or an ISO timestamp')
    cutoff = max(operands) if end else min(operands)
    return lambda value: (stamp := value if isinstance(value, datetime) else _stamp(value)) is not None and (
        stamp <= cutoff if end else stamp >= cutoff)


def _match_rule(rule):
    spec = _field_for_id(rule.field)
    operator, values = rule.operator, rule.values
    if not isinstance(operator, str) or operator not in _OPERATOR_LABELS:
        raise FilterError(f'Unknown filter operator: {operator!r}')
    if not isinstance(values, tuple) or not all(isinstance(v, str) for v in values):
        raise FilterError('Filter values must be text')
    existence = operator in _EXISTENCE
    typed = operator in _TYPED
    if existence:
        if values:
            raise FilterError('Existence operators do not take values')
    elif not values:
        raise FilterError('Choose at least one text value for each rule')
    positive = operator not in ('is_not', 'not_contains', 'not_exists')
    shared = spec.aliases is not None
    shared_eq = shared and operator in ('is', 'is_not') and spec.key in (
        *_SHARED_NUMBERS, 'host', 'cache', 'scheme', 'protocol', 'tls', 'client_ip')
    if shared_eq:
        if spec.key in _SHARED_NUMBERS:
            numbers = tuple(map(_number, values))
            choices = frozenset(numbers) - {None}
            display_choices = frozenset(value for value, number in zip(values, numbers) if number is None)

            def test_shared(source, key, canonical):
                return canonical in choices or (
                    bool(display_choices)
                    and _shared_display(spec, source, key, _canonical_text(canonical)) in display_choices
                )
        else:
            choices = frozenset(_canonical(spec, 'teo', spec.key, value, {}) for value in values)

            def test_shared(source, key, canonical):
                return canonical in choices
    elif not existence:
        test = _typed_matcher(operator, values) if typed else _match_text(operator, values)
    source, key = spec.source, spec.key

    def matches(document):
        actual = document.get('Source')
        if source != 'meta' and (actual not in spec.aliases if shared else actual != source):
            return rule.negated
        fields = document if source == 'meta' else document.get('Fields') or {}
        try:
            if shared:
                if existence:
                    present = any(
                        _populated(value := fields.get(alias, _MISSING)) and (alias != 'msec' or value != '')
                        for alias in spec.aliases[actual]
                    )
                    result = present == positive
                else:
                    selected = _shared_value(spec, actual, fields)
                    if selected is None:
                        result = False
                    elif typed:
                        result = test(selected[2])
                    elif shared_eq:
                        result = test_shared(actual, selected[0], selected[2]) == positive
                    else:
                        result = any(test(text) for text in _shared_texts(spec, actual, *selected)) == positive
            else:
                value = fields.get(key, _MISSING)
                if existence:
                    result = _populated(value) == positive
                elif value is _MISSING:
                    result = False
                elif typed:
                    if operator in _DATES and source == 'nginx' and key == 'msec':
                        value = _log_stamp(key, value)
                    result = _populated(value) and test(value)
                else:
                    raw = _raw_text(value)
                    if test(raw):
                        result = positive
                    else:
                        parsed = field_text(source, key, value)
                        result = (parsed != raw and test(parsed)) == positive
            return result != rule.negated
        except RecursionError as exc:
            raise FilterError(f'{spec.title} is nested too deeply to match') from exc

    return matches


@dataclass(frozen=True, slots=True)
class CompiledFilter:
    rule_count: int
    _predicate: Callable[[dict], bool]

    @property
    def active(self):
        return self.rule_count != 0

    def matches(self, document):
        return self._predicate(document)


def compile_filter(tree):
    """Validate a filter once and compile its short-circuiting predicate."""
    rule_count = 0

    def compile_node(node, depth):
        nonlocal rule_count
        if depth > _MAX_DEPTH:
            raise FilterError(f'Filters may be nested up to {_MAX_DEPTH} levels')
        if isinstance(node, (Rule, Group)) and type(node.negated) is not bool:
            raise FilterError('Filter negation must be true or false')
        if isinstance(node, Rule):
            rule_count += 1
            if rule_count > _MAX_RULES:
                raise FilterError(f'Filters may contain up to {_MAX_RULES} rules')
            return _match_rule(node)
        if not isinstance(node, Group) or node.kind not in ('AND', 'OR'):
            raise FilterError('Choose an AND or OR group')
        if not isinstance(node.children, tuple):
            raise FilterError('Invalid filter group children')
        if not node.children:
            if depth == 1 and not node.negated:
                return lambda _: True
            raise FilterError('Each nested group needs at least one condition')
        predicates = tuple(compile_node(child, depth + 1) for child in node.children)
        combine = all if node.kind == 'AND' else any
        return lambda document: combine(predicate(document) for predicate in predicates) != node.negated

    predicate = compile_node(tree, 1)
    return CompiledFilter(rule_count, predicate)
