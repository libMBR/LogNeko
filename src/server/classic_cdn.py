"""Downloads settled packages from the Tencent classic CDN."""

import argparse
import base64
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import re
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote_to_bytes, urlsplit
from shared.cdn import CST, DOMAIN
from shared.config import config_path, configure, get_config


AREAS = ('mainland', 'overseas')
ENDPOINTS = {'china': 'cdn.tencentcloudapi.com', 'intl': 'cdn.intl.tencentcloudapi.com'}
ACTION = 'DescribeCdnDomainLogs'
DOWNLOAD_HOSTS = {'log-download.cdn.qcloud.com'}
MAX_GZIP = 128 * 1024 ** 2
MAX_API = 1024 ** 2
PAGE_SIZE = 100
MAX_RESULTS = 10_000
ONE_SECOND = timedelta(seconds=1)


class PullError(Exception):
    """An error safe to report without printing credentials or signed URLs."""


@dataclass(frozen=True, repr=False)
class DownloadProxy:
    host: str
    port: int
    authorization: str | None = None


def parse_download_proxy(value):
    if not isinstance(value, str) or not re.fullmatch(r'[!-~]{1,8192}', value):
        raise PullError('download_proxy requires an HTTP proxy URL')
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise PullError('download_proxy has an invalid hostname or port') from None
    if (parts.scheme != 'http' or not host or parts.path not in ('', '/') or any(c in value for c in '?#\\')
            or '%' in host or port == 0):
        raise PullError('download_proxy supports HTTP CONNECT only')
    authorization = None
    if parts.username is not None:
        username, password = unquote_to_bytes(parts.username), unquote_to_bytes(parts.password or '')
        if b':' in username or any(byte < 32 or byte == 127 for byte in username + password):
            raise PullError('download_proxy credentials contain unsupported characters')
        authorization = 'Basic ' + base64.b64encode(username + b':' + password).decode('ascii')
    return DownloadProxy(host, port or 80, authorization)


@dataclass(repr=False)
class Credentials:
    secret_id: str
    secret_key: str
    token: str | None
    endpoint: str
    targets: tuple[tuple[str, str], ...]
    download_proxy: DownloadProxy | None = None


def load_credentials(path, *, download_proxy=None):
    try:
        with path.open('rb') as stream:
            data = stream.read(128 * 1024 + 1)
        if len(data) > 128 * 1024:
            raise PullError('credential JSON exceeds 128 KiB')
        cfg = json.loads(data)
    except (OSError, ValueError, RecursionError):
        raise PullError('could not read credential JSON') from None
    if not isinstance(cfg, dict):
        raise PullError('credential JSON must be an object')
    secret_id, secret_key, token = (cfg.get(key) for key in ('secret_id', 'secret_key', 'token'))
    if not isinstance(secret_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', secret_id):
        raise PullError('credential JSON requires a valid secret_id')
    if not isinstance(secret_key, str) or not re.fullmatch(r'[!-~]{1,256}', secret_key):
        raise PullError('credential JSON requires a valid secret_key')
    if token is not None and (not isinstance(token, str) or not re.fullmatch(r'[!-~]{1,8192}', token)):
        raise PullError('credential JSON has an invalid token')
    endpoint = cfg.get('endpoint', 'china')
    if not isinstance(endpoint, str) or endpoint not in ENDPOINTS:
        raise PullError('credential JSON endpoint must be china or intl')
    domains = cfg.get('domains')
    if not isinstance(domains, list) or not domains:
        raise PullError('credential JSON requires a nonempty domains array')
    targets = {}
    for entry in domains:
        domain = entry.get('domain') if isinstance(entry, dict) else None
        areas = entry.get('areas') if isinstance(entry, dict) else None
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain):
            raise PullError('each domains entry requires a DNS domain')
        if not isinstance(areas, list) or not areas or any(area not in AREAS for area in areas):
            raise PullError('each domains entry requires mainland and/or overseas in its areas array')
        targets.update(dict.fromkeys((domain.lower().rstrip('.'), area) for area in areas))
    if download_proxy is None and 'download_proxy' in cfg:
        download_proxy = cfg['download_proxy']
    proxy = parse_download_proxy(download_proxy) if download_proxy is not None else None
    return Credentials(secret_id, secret_key, token, ENDPOINTS[endpoint], tuple(targets), proxy)


def tc3_headers(credentials, payload, timestamp):
    # Tencent Cloud API Signature v3: https://www.tencentcloud.com/document/product/1159/50362
    algorithm = 'TC3-HMAC-SHA256'
    content_type = 'application/json; charset=utf-8'
    signed_headers = 'content-type;host;x-tc-action'
    canonical = (f'POST\n/\n\ncontent-type:{content_type}\nhost:{credentials.endpoint}\n'
                 f'x-tc-action:{ACTION.lower()}\n\n{signed_headers}\n{hashlib.sha256(payload).hexdigest()}')
    day = datetime.fromtimestamp(timestamp, timezone.utc).date().isoformat()
    scope = f'{day}/cdn/tc3_request'
    message = f'{algorithm}\n{timestamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}'
    key = b'TC3' + credentials.secret_key.encode('ascii')
    for text in (day.encode('ascii'), b'cdn', b'tc3_request'):
        key = hmac.digest(key, text, 'sha256')
    signature = hmac.digest(key, message.encode('ascii'), 'sha256').hex()
    headers = {'Host': credentials.endpoint, 'Content-Type': content_type, 'X-TC-Action': ACTION,
               'X-TC-Version': '2018-06-06', 'X-TC-Timestamp': str(timestamp),
               'Authorization': f'{algorithm} Credential={credentials.secret_id}/{scope}, '
                                f'SignedHeaders={signed_headers}, Signature={signature}'}
    if credentials.token is not None:
        headers['X-TC-Token'] = credentials.token
    return headers


@contextmanager
def https_response(tls, host, method, target, operation, *, body=None, headers=None, proxy=None):
    endpoint, port = (proxy.host, proxy.port) if proxy is not None else (host, 443)
    with closing(http.client.HTTPSConnection(endpoint, port, context=tls, timeout=get_config()['cdn']['network_timeout'])) as conn:
        try:
            if proxy is not None:
                connect_headers = {'Proxy-Authorization': proxy.authorization} if proxy.authorization else {}
                conn.set_tunnel(host, 443, headers=connect_headers)
            conn.request(method, target, body=body, headers=headers or {})
            with conn.getresponse() as reply:
                if reply.status != 200:
                    raise PullError(f'{operation}: HTTP {reply.status}')
                yield reply
        except (OSError, http.client.HTTPException, ValueError):
            raise PullError(f'{operation}: transfer failed') from None


def list_packages(tls, credentials, domain, area, start, end):
    # https://www.tencentcloud.com/document/product/228/33599
    params = {'Domain': domain, 'Area': area, 'LogType': 'access', 'Limit': PAGE_SIZE,
              'StartTime': start.strftime('%Y-%m-%d %H:%M:%S'),
              'EndTime': end.strftime('%Y-%m-%d %H:%M:%S')}
    offset = 0
    while True:
        params['Offset'] = offset
        payload = json.dumps(params, separators=(',', ':')).encode()
        time.sleep(0.05)  # The API permits up to 20 requests per second.
        headers = tc3_headers(credentials, payload, int(time.time()))
        with https_response(tls, credentials.endpoint, 'POST', '/', ACTION, body=payload, headers=headers) as reply:
            data = reply.read(MAX_API + 1)
        if len(data) > MAX_API:
            raise PullError(f'{ACTION}: response exceeds 1 MiB')
        try:
            result = json.loads(data)['Response']
        except (ValueError, KeyError, TypeError, RecursionError):
            raise PullError(f'{ACTION}: invalid response') from None
        if not isinstance(result, dict):
            raise PullError(f'{ACTION}: invalid response')
        if 'Error' in result:
            error = result['Error']
            code = error.get('Code') if isinstance(error, dict) else None
            category = code.partition('.')[0] if isinstance(code, str) else ''
            if category not in ('AuthFailure', 'InternalError', 'InvalidParameter', 'MissingParameter',
                                'RequestLimitExceeded', 'ResourceNotFound', 'UnauthorizedOperation',
                                'UnsupportedOperation'):
                category = 'API error'
            request_id = result.get('RequestId')
            reference = (f' (request {request_id})' if isinstance(request_id, str) and
                         re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}', request_id) else '')
            raise PullError(f'{ACTION}: {category}{reference}')
        total, page = result.get('TotalCount'), result.get('DomainLogs')
        if type(total) is not int or not 0 <= total <= MAX_RESULTS:
            raise PullError(f'{ACTION}: invalid package count')
        if total == 0 and page is None:
            return
        if not isinstance(page, list) or len(page) > PAGE_SIZE or offset + len(page) > total:
            raise PullError(f'{ACTION}: invalid package page')
        yield from page
        offset += len(page)
        if offset == total:
            return
        if not page:
            raise PullError(f'{ACTION}: incomplete package page')


def download_target(url):
    if not isinstance(url, str) or not re.fullmatch(r'[!-~]{1,8192}', url) or '\\' in url:
        raise PullError('invalid CDN package URL')
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise PullError('invalid CDN package URL') from None
    # The API examples can advertise HTTP. Always use HTTPS on the same approved hostname.
    host = parsed.netloc.lower()
    if (parsed.scheme not in ('http', 'https') or host not in DOWNLOAD_HOSTS or '#' in url
            or not parsed.path.startswith('/') or not parsed.path.endswith('.gz') or not parsed.query):
        raise PullError('CDN package URL does not match an approved HTTPS download host and path')
    return host, parsed.path, f'{parsed.path}?{parsed.query}'


@contextmanager
def download_package(tls, state, host, target, file_size, *, proxy=None):
    if file_size is not None and (type(file_size) is not int or not 0 < file_size <= MAX_GZIP):
        raise PullError('CDN package has an invalid size or exceeds 128 MiB')
    # The importer inherits the file descriptor, so its kernel offset must match seek().
    with tempfile.TemporaryFile(dir=state, buffering=0) as gzip_file:
        with https_response(tls, host, 'GET', target, 'CDN download', proxy=proxy) as reply:
            header = reply.getheader('Content-Length')
            if header is not None and (not re.fullmatch(r'[0-9]{1,12}', header) or int(header) > MAX_GZIP):
                raise PullError('CDN response has an invalid length or exceeds 128 MiB')
            received = 0
            while chunk := reply.read(min(256 * 1024, MAX_GZIP + 1 - received)):
                received += len(chunk)
                if received > MAX_GZIP:
                    raise PullError('CDN package exceeds 128 MiB')
                gzip_file.write(chunk)
            if ((header is not None and received != int(header)) or
                    (file_size is not None and received != file_size)):
                raise PullError('CDN package length differs from the advertised size')
        gzip_file.seek(0)
        if gzip_file.read(3) != b'\x1f\x8b\x08':
            raise PullError('CDN package is not gzip')
        gzip_file.seek(0)
        yield gzip_file


@contextmanager
def collector_lock(path):
    if path is None:
        yield ()
    else:
        import fcntl

        with path.open('ab') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield (lock.fileno(),)


def run_collector(state, command, *args, stdin=None, lock_fds=()):
    operation = f'python3 -m server.collector {command}'
    try:
        result = subprocess.run([sys.executable, '-m', 'server.collector', '--config', str(config_path()),
                                 '--state', str(state), command, *args], stdin=stdin,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                pass_fds=lock_fds, timeout=get_config()['cdn']['importer_timeout'])
    except subprocess.TimeoutExpired:
        raise PullError(f'{operation} timed out') from None
    except OSError:
        raise PullError(f'could not start {operation}') from None
    if result.returncode:
        raise PullError(f'{operation} exited with status {result.returncode}')


def package_times(package):
    try:
        return tuple(datetime.strptime(package[key], '%Y-%m-%d %H:%M:%S').replace(tzinfo=CST)
                     for key in ('StartTime', 'EndTime'))
    except (KeyError, ValueError, TypeError):
        raise PullError('CDN package has invalid timestamps') from None


def pull(tls, credentials, state, days, collect_lock=None):
    now = datetime.now(CST)
    # Ask for full hours inside the 30-day retention and beyond the settling delay.
    settled = (now - timedelta(hours=get_config()['cdn']['settle_hours'])).replace(minute=0, second=0, microsecond=0)
    oldest = (now - timedelta(days=30) + timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
    start = max(oldest, settled - timedelta(days=days))
    imported = skipped = failures = 0
    with closing(sqlite3.connect(state / 'classic-cdn.sqlite3', timeout=60)) as db:
        with db:
            db.execute('''CREATE TABLE IF NOT EXISTS package (
                domain TEXT, area TEXT, path_hash BLOB, day TEXT, PRIMARY KEY (domain, area, path_hash)
            ) WITHOUT ROWID''')
            db.execute('DELETE FROM package WHERE day < ?', ((oldest.date() - timedelta(days=2)).isoformat(),))
        while start < settled:
            next_day = (start + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            stop = min(settled, next_day) - ONE_SECOND
            for domain, area in credentials.targets:
                label = f'{domain}/{area}/{start.date().isoformat()}'
                try:
                    for package in list_packages(tls, credentials, domain, area, start, stop):
                        try:
                            if not isinstance(package, dict) or str(package.get('Area', '')).lower() != area:
                                raise PullError('CDN package area differs from the requested area')
                            first, last = package_times(package)
                            if first > last:
                                raise PullError('CDN package has an inverted time range')
                            if not start <= first <= stop or last >= settled:
                                continue
                            host, path, target = download_target(package.get('LogPath'))
                            # Tokens and hostnames can rotate. Once a settled package is archived,
                            # re-importing a later rewrite would double-count overlapping log lines.
                            key = (domain, area, hashlib.sha256(path.encode('ascii')).digest())
                            if db.execute('SELECT 1 FROM package WHERE domain=? AND area=? AND path_hash=?',
                                          key).fetchone():
                                skipped += 1
                                continue
                            with download_package(tls, state, host, target, package.get('FileSize'),
                                                  proxy=credentials.download_proxy) as gzip_file:
                                with collector_lock(collect_lock) as lock_fds, db:
                                    # Another pull may have archived this ID while we downloaded it.
                                    if not db.execute('INSERT OR IGNORE INTO package VALUES (?,?,?,?)',
                                                      (*key, first.date().isoformat())).rowcount:
                                        skipped += 1
                                        continue
                                    run_collector(state, 'import-qcloud', area, stdin=gzip_file, lock_fds=lock_fds)
                            imported += 1
                        except PullError as err:
                            failures += 1
                            print(f'{label}: {err}', file=sys.stderr)
                except PullError as err:
                    failures += 1
                    print(f'{label}: {err}', file=sys.stderr)
            start = next_day
    print(f'Tencent CDN packages: imported={imported} already_seen={skipped} errors={failures}')
    with collector_lock(collect_lock) as lock_fds:
        run_collector(state, 'report', lock_fds=lock_fds)
    return bool(failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        'Credential JSON fields: secret_id, secret_key, domains (array of objects with domain and areas); '
        'optional token, endpoint (china or intl), and download_proxy (HTTP CONNECT URL).'))
    parser.add_argument('--config', type=Path, help='Path to the site TOML file that overlays bundled defaults.')
    parser.add_argument('--credentials', type=Path, help='path to credential JSON')
    parser.add_argument('--state', type=Path, help='LogNeko state directory')
    parser.add_argument('--collect-lock', type=Path, help='shared collector lock for imports and reporting')
    parser.add_argument('--download-proxy', help='HTTP CONNECT proxy for log packages; API requests stay direct')
    parser.add_argument('--days', type=int,
                        help='Number of days of settled Tencent packages to download, up to the 30-day provider window.')
    args = parser.parse_args()
    config = configure(args.config)
    args.credentials = args.credentials or Path(config['cdn']['credentials'])
    args.state = args.state or Path(config['paths']['state'])
    args.days = args.days if args.days is not None else config['cdn']['days']
    if not 1 <= args.days <= 30:
        parser.error('--days must be between 1 and 30')
    try:
        from shared.qcloud_parts import _account

        _account(config['cdn']['account_id'])
        credentials = load_credentials(args.credentials, download_proxy=args.download_proxy)
        args.state.mkdir(parents=True, exist_ok=True)
        return pull(ssl.create_default_context(), credentials, args.state, args.days, args.collect_lock)
    except (PullError, ValueError) as err:
        print(err, file=sys.stderr)
    except (OSError, sqlite3.Error):
        print('could not access the Tencent CDN archive state or TLS configuration', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
