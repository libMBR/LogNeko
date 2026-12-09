"""Group archived request fields for the parsed detail view."""
import json
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal, DecimalException
from http import HTTPStatus

from shared.archive import CST
from client.panel import format_traffic
from client.status import explicit_timeout


_EDGEONE_SECTIONS = (
    ('General', (
        ('RequestID', 'Request ID'), ('LogTime', 'Logged'), ('EdgeEndTime', 'Completed'),
        ('ParentRequestID', 'Parent ID'), ('EdgeFunctionSubrequest', 'Subrequest'),
        ('ContentID', 'Content ID'),
    )),
    ('Client', (
        ('ClientIP', 'IP'), ('ClientRegion', 'Country'), ('ClientState', 'Region'),
        ('ClientISP', 'ISP'), ('ClientDeviceType', 'Device'), ('ClientPort', 'Port'),
        ('ClientConnectionID', 'Connection ID'), ('ClientASN', 'ASN'),
        ('ClientASNDescription', 'Network'), ('ClientCity', 'City'),
    )),
    ('Request', (
        ('RequestTime', 'Started'), ('RequestHost', 'Host'), ('RequestBytes', 'Size'),
        ('RequestMethod', 'Method'), ('RequestUrl', 'Path'), ('RequestUrlQueryString', 'Query'),
        ('RequestUA', 'User Agent'), ('RequestRange', 'Range'), ('RequestReferer', 'Referer'),
        ('RequestProtocol', 'Protocol'), ('RemotePort', 'Server Port'),
        ('RequestSSLProtocol', 'SSL/TLS'), ('RequestBodyBytes', 'Body'),
        ('RequestStatus', 'State'), ('RequestScheme', 'Scheme'),
    )),
    ('Response', (
        ('EdgeCacheStatus', 'Cache'), ('EdgeResponseStatusCode', 'Status'),
        ('EdgeResponseBytes', 'Size'), ('EdgeResponseTime', 'Duration'),
        ('EdgeInternalTime', 'Edge Time'), ('EdgeResponseBodyBytes', 'Body'),
    )),
    ('Edge', (
        ('EdgeServerID', 'Server ID'), ('EdgeServerIP', 'IP'), ('EdgeSeverRegion', 'Country'),
        ('EdgeServerRegionTopDivision', 'Region'), ('EdgeException', 'Exception'),
    )),
    ('Origin', (
        ('OriginDNSResponseDuration', 'DNS'), ('OriginIP', 'IP'),
        ('OriginRequestHeaderSendDuration', 'Send Headers'), ('OriginSSLProtocol', 'SSL/TLS'),
        ('OriginTCPHandshakeDuration', 'TCP Connect'), ('OriginTLSHandshakeDuration', 'TLS Handshake'),
        ('OriginResponseHeaderDuration', 'Wait Headers'), ('OriginResponseStatusCode', 'Status'),
        ('OriginDomain', 'Host'),
    )),
    ('Security', (
        ('BotClassAttacker', 'Attacker'), ('BotClassProxy', 'Proxy'),
        ('BotClassScanner', 'Scanner'), ('BotClassAccountTakeOver', 'Account Takeover'),
        ('BotClassMaliciousBot', 'Malicious Bot'), ('SecurityModule', 'Module'),
        ('SecurityRuleID', 'Rule ID'), ('SecurityAction', 'Action'), ('BotTag', 'Bot Tag'),
        ('BotCharacteristic', 'Bot Signals'), ('JA3Hash', 'JA3'), ('ChallengeState', 'Challenge'),
        ('ClientAttestationResultDetails', 'Attestation Result'),
        ('SecurityMatchingRules', 'Matched Rules'), ('JA4Fingerprint', 'JA4'),
        ('SecurityRuleDescription', 'Rule'), ('ClientAttestation', 'Attestation'),
        ('ClientAttestationClientRisk', 'Client Risk'), ('ClientAttestationUserRisk', 'User Risk'),
    )),
)
_NGINX_SECTIONS = (
    ('General', (
        ('request_id', 'Request ID'), ('eo_log_uuid', 'EO ID'),
        ('time_iso8601', 'Logged'), ('msec', 'Logged (Precise)'), ('schema', 'Schema'),
    )),
    ('Client', (
        ('remote_addr', 'Client IP'), ('peer_addr', 'Peer IP'),
        ('remote_port', 'Client Port'), ('peer_port', 'Peer Port'),
        ('eo_connecting_ip', 'EO Client IP'), ('forwarded_for', 'Forwarded For'),
        ('cf_connecting_ip', 'CF Client IP'), ('connection', 'Connection ID'),
        ('connection_requests', 'Connection Requests'),
    )),
    ('Request', (
        ('host', 'Host'), ('http_host', 'Host Header'), ('request_length', 'Size'),
        ('request_method', 'Method'), ('request_uri', 'URI'), ('http_user_agent', 'User Agent'),
        ('http_referer', 'Referer'), ('server_protocol', 'Protocol'), ('server_port', 'Server Port'),
        ('ssl_protocol', 'SSL/TLS'), ('ssl_server_name', 'TLS Server Name'),
        ('request_completion', 'State'), ('scheme', 'Scheme'),
    )),
    ('Response', (
        ('upstream_cache_status', 'Cache'), ('status', 'Status'), ('bytes_sent', 'Size'),
        ('request_time', 'Duration'), ('body_bytes_sent', 'Body'),
    )),
    ('Edge', (('cf_ray', 'CF Ray ID'),)),
    ('Origin', (
        ('node', 'Node'), ('server_addr', 'Server IP'), ('server_name', 'Server Name'),
        ('upstream_addr', 'Upstream Address'), ('upstream_connect_time', 'TCP Connect'),
        ('upstream_header_time', 'Wait Headers'), ('upstream_response_time', 'Upstream Duration'),
        ('upstream_status', 'Upstream Status'), ('upstream_bytes_received', 'Upstream Size'),
    )),
)
_SCHEMAS = {'teo': _EDGEONE_SECTIONS, 'nginx': _NGINX_SECTIONS}
_SCHEMA_FIELDS = {source: frozenset(key for _, section in schema for key, _ in section)
                  for source, schema in _SCHEMAS.items()}
_STRUCTURED_FIELDS = frozenset(key for key, _ in _EDGEONE_SECTIONS[-1][1])
_ACRONYMS = frozenset('ASN CF DNS EO HTTP HTTPS ID IP ISP JA3 JA4 JSON SSL TCP TLS UA URI URL UUID'.split())
_WORD_BOUNDARY = re.compile(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|_+')
_UPSTREAM_SEPARATOR = re.compile(r'(\s*[,;:]\s*)')
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def field_label(key):
    """Label an unrecognized archive field for Parsed detail."""
    words = _WORD_BOUNDARY.sub(' ', key).split()
    return ' '.join(word.upper() if word.upper() in _ACRONYMS else word.capitalize()
                    for word in words) or key


def _lines(value, indent='', label=''):
    if isinstance(value, (dict, list)) and value:
        if label:
            yield indent + label.rstrip()
            indent += '  '
        if isinstance(value, dict):
            for key, item in value.items():
                yield from _lines(item, indent, f'{field_label(key)} - ')
        else:
            for item in value:
                yield from _lines(item, indent, '- ')
    else:
        if value is None or value == '' or isinstance(value, (dict, list)):
            text = '—'
        elif isinstance(value, bool):
            text = 'Yes' if value else 'No'
        else:
            text = str(value)
        yield indent + label + text


def _text(value):
    return '\n'.join(_lines(value))


def _display_time(stamp, local_timezone):
    if stamp.utcoffset() is not None:
        stamp = stamp.astimezone(local_timezone).replace(tzinfo=None)
    return stamp.isoformat(sep=' ')


def _bytes(value):
    try:
        if type(value) is int or isinstance(value, str):
            size = int(value)
            return format_traffic(size) + (f' ({size:,} B)' if abs(size) >= 1000 else '')
    except (ValueError, OverflowError):
        pass
    return _text(value)


def _status(value):
    try:
        if type(value) is int or isinstance(value, str):
            status = HTTPStatus(int(value))
            return f'{status.value} {status.phrase}'
    except (ValueError, OverflowError):
        pass
    return _text(value)


def _duration(value, milliseconds):
    if type(value) in (int, float, str):
        try:
            duration = Decimal(str(value))
            if duration.is_finite():
                text = format(duration * milliseconds, 'f')
                return (text.rstrip('0').rstrip('.') if '.' in text else text) + ' ms'
        except DecimalException:
            pass
    return _text(value)


def _tls(value):
    if isinstance(value, str):
        match = re.fullmatch(r'(TLS|SSL)v?\s*(\d+(?:\.\d+)?)', value, re.IGNORECASE)
        if match:
            return f'{match[1].upper()} {match[2]}'
    return _text(value)


def _edgeone_text(key, value, local_timezone):
    if (key in _STRUCTURED_FIELDS and isinstance(value, str)
            and value.lstrip().startswith(('[', '{'))):
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, RecursionError):
            pass
    if key in ('LogTime', 'RequestTime', 'EdgeEndTime') and isinstance(value, str):
        try:
            return _display_time(datetime.fromisoformat(value), local_timezone)
        except (ValueError, OverflowError):
            pass
    if key in ('RequestBytes', 'RequestBodyBytes', 'EdgeResponseBytes', 'EdgeResponseBodyBytes'):
        return _bytes(value)
    if key in ('EdgeResponseStatusCode', 'OriginResponseStatusCode'):
        return _status(value)
    if key in ('EdgeResponseTime', 'EdgeInternalTime', 'OriginDNSResponseDuration',
               'OriginRequestHeaderSendDuration', 'OriginTCPHandshakeDuration',
               'OriginTLSHandshakeDuration', 'OriginResponseHeaderDuration'):
        return _duration(value, 1)
    if key in ('RequestSSLProtocol', 'OriginSSLProtocol'):
        return _tls(value)
    return _text(value)


def _nginx_text(key, value, local_timezone):
    if value == '-':
        return '—'
    try:
        if key == 'time_iso8601' and isinstance(value, str):
            return _display_time(datetime.fromisoformat(value), local_timezone)
        if key == 'msec' and type(value) in (int, float, str):
            stamp = _EPOCH + timedelta(microseconds=int(Decimal(str(value)) * 1_000_000))
            return _display_time(stamp, local_timezone)
    except (ValueError, OverflowError, DecimalException):
        pass
    if key == 'request_time':
        return _duration(value, 1000)
    if key == 'status':
        return _status(value)
    if key in ('bytes_sent', 'body_bytes_sent', 'request_length'):
        return _bytes(value)
    if key == 'ssl_protocol':
        return _tls(value)
    if key in ('upstream_connect_time', 'upstream_header_time', 'upstream_response_time',
               'upstream_status', 'upstream_bytes_received'):
        formatter = (_status if key == 'upstream_status' else _bytes if key == 'upstream_bytes_received'
                     else lambda item: _duration(item, 1000))
        if isinstance(value, str) and value:
            parts = _UPSTREAM_SEPARATOR.split(value)
            return ''.join(part if i % 2 else '—' if part == '-' else formatter(part)
                           for i, part in enumerate(parts))
        return formatter(value)
    return _text(value)


def field_sections(source):
    """Return the Parsed field sections and aliases for a source."""
    return _SCHEMAS.get(source, ())


def field_text(source, key, value, local_timezone=CST):
    """Format a present field as it appears in Parsed detail."""
    if key in _SCHEMA_FIELDS.get(source, ()):
        formatter = _nginx_text if source == 'nginx' else _edgeone_text
        return formatter(key, value, local_timezone)
    return _text(value)


def _other_fields(fields, known):
    used = set()
    for key, value in fields.items():
        if key not in known:
            label = field_label(key)
            base = label
            suffix = 2
            while label in used:
                label = f'{base} ({suffix})'
                suffix += 1
            used.add(label)
            yield label, _text(value)


def _record_sections(document, local_timezone, hidden=()):
    fields = document['Fields']
    source = document.get('Source', 'teo')
    for title, aliases in field_sections(source):
        rows = tuple((label, field_text(source, key, fields[key], local_timezone))
                     for key, label in aliases if key in fields and key not in hidden)
        if rows:
            yield title, rows
    other = tuple(_other_fields(fields, _SCHEMA_FIELDS.get(source, ())))
    if other:
        yield 'Other', other
    archive = tuple((key, _text(value)) for key, value in document.items()
                    if key not in ('Fields', 'Related logs'))
    if archive:
        yield 'Archive', archive


def request_sections(document, local_timezone=CST, *, merged=False, with_timeout=False):
    """Project originals and optionally combine equivalent fields in related logs."""
    related = document.get('Related logs') or ()
    records = (document, *related)
    sources = [record.get('Source', 'teo') for record in records]
    names = [f'{source}/{record["Node/feed"]}' if record.get('Node/feed') else source
             for source, record in zip(sources, records)]
    timeouts = [explicit_timeout(source, record['Fields']) for source, record in zip(sources, records)]
    hidden = [set() for _ in records]
    sections = []

    def add(title, rows):
        rows = tuple(rows)
        sections.append((title, rows if with_timeout else tuple((label, value) for label, value, _ in rows)))

    if merged and related:
        from client.filter import SHARED_FIELDS, shared_field_display

        common = {}
        for spec in SHARED_FIELDS.values():
            values = {}
            participating = set()
            for index, (record, source) in enumerate(zip(records, sources)):
                value = shared_field_display(spec, source, record['Fields'])
                if value is not None:
                    values.setdefault(value or '—', []).append(index)
                    participating.add(source)
            if len(participating) < 2:
                continue
            rows = common.setdefault(spec.section, [])
            for value, indices in values.items():
                suffix = ', '.join(dict.fromkeys(names[index] for index in indices))
                label = spec.label if len(values) == 1 else f'{spec.label} ({suffix})'
                rows.append((label, value, any(timeouts[index] for index in indices)))
                for index in indices:
                    aliases = spec.aliases[sources[index]]
                    hidden[index].add(next(key for key in aliases if key in records[index]['Fields'] and
                                           shared_field_display(spec, sources[index],
                                                                {key: records[index]['Fields'][key]}) is not None))
        for name, rows in common.items():
            add(f'Shared · {name}', rows)

    for index, record in enumerate(records):
        for name, rows in _record_sections(record, local_timezone, hidden[index]):
            title = f'{names[index]} · {name}' if related else name
            add(title, ((label, value, timeouts[index]) for label, value in rows))
    return sections
