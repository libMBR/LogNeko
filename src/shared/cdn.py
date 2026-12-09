from datetime import datetime, timedelta, timezone
import re

CST = timezone(timedelta(hours=8))

# Tencent accepts CDN domain labels with underscores, alongside standard hostnames.
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+'
                    r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.?', re.ASCII | re.I)

# Tencent's offline format (not CLS JSON): https://cloud.tencent.com/document/product/228/6316
# Mainland and overseas use the same positions; newer logs add client port after hit/miss.
SEP = rb'[ \t]+'
FIELD = rb'(?:"(?:[^"\\\r\n]|\\[^\r\n])*+"|[^\s"]+)'
ROW = re.compile(SEP.join((
    rb'([0-9]{14})', rb'(?=[0-9a-fA-F]*[.:])[0-9a-fA-F:.]+', rb'([a-zA-Z0-9.-]{1,253})', rb'(' + FIELD + rb')',
    rb'([0-9]{1,19})', rb'-?[0-9]+', rb'-?[0-9]+', rb'([0-9]{1,3})',
    FIELD, rb'[0-9]+', rb'(' + FIELD + rb')', FIELD, rb'(\S+)', rb'(?:HTTP/\S+|HTTPS?)', rb'(hit|miss)',
)) + rb'(?:[ \t]+(?:[0-9]{1,5}|-))?[ \t]*\r?\n?', re.ASCII | re.I)


def parse_line(line: bytes, *, with_request=False):
    """Return summary fields, optionally followed by the request method and URI."""
    match = ROW.fullmatch(line)
    if not match:
        return None
    stamp, raw_host, uri, raw_size, raw_status, ua, method, hit = match.groups()
    host = raw_host.decode('ascii')
    size, status = int(raw_size), int(raw_status)
    # Tencent's own mainland example includes a status of 0.
    if not DOMAIN.fullmatch(host) or size > 2**63 - 1 or (status != 0 and not 100 <= status <= 599):
        return None
    try:
        when = datetime(int(stamp[:4]), int(stamp[4:6]), int(stamp[6:8]),
                        int(stamp[8:10]), int(stamp[10:12]), int(stamp[12:14]), tzinfo=CST)
    except ValueError:
        return None
    row = (when, host.lower().removesuffix('.'), size, status, b'uptime-kuma' in ua.lower(), hit.lower() == b'hit')
    if with_request:
        return (*row, method.decode('ascii', 'replace'), uri.strip(b'"').decode('utf-8', 'replace'))
    return row
