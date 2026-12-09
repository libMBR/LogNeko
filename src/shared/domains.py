import ipaddress
from functools import lru_cache
from pathlib import Path
import re


def _ascii_name(name):
    return name.encode('idna').decode('ascii').lower()


@lru_cache(maxsize=1)
def _suffix_rules():
    text = Path(__file__).with_name('public_suffix_list.dat').read_text(encoding='utf-8')
    if 'BEGIN ICANN DOMAINS' not in text or 'END PRIVATE DOMAINS' not in text:
        raise ValueError('Invalid public suffix list')
    exact, wildcard, exceptions = set(), set(), set()
    for line in text.splitlines():
        rule = line.split('//', 1)[0].strip()
        if not rule:
            continue
        if rule.startswith('!'):
            exceptions.add(_ascii_name(rule[1:]))
        elif rule.startswith('*.'):
            wildcard.add(_ascii_name(rule[2:]))
        else:
            exact.add(_ascii_name(rule))
    return exact, wildcard, exceptions


def _host_name(host):
    host = str(host).strip().lower().rstrip('.')
    if host.startswith('[') and ']' in host:
        host = host[1:host.index(']')]
    elif host.count(':') == 1:
        name, port = host.rsplit(':', 1)
        if port.isdecimal():
            host = name.rstrip('.')
    try:
        address = ipaddress.ip_address(host)
        return f'[{address}]' if address.version == 6 else str(address)
    except ValueError:
        try:
            return _ascii_name(host) if host else ''
        except UnicodeError:
            return host


@lru_cache(maxsize=4096)
def root_domain(host):
    """Return the registrable domain; keep IPs and single labels independent."""
    name = _host_name(host)
    if not name or name.startswith('[') or '.' not in name:
        return name
    try:
        ipaddress.ip_address(name)
        return name
    except ValueError:
        pass
    exact, wildcard, exceptions = _suffix_rules()
    labels = name.split('.')
    suffix_size = 1  # PSL's implicit wildcard for an unlisted suffix.
    for index in range(len(labels)):
        suffix = '.'.join(labels[index:])
        if suffix in exceptions:
            suffix_size = len(labels) - index - 1
            break
        if suffix in exact:
            suffix_size = max(suffix_size, len(labels) - index)
        if index + 1 < len(labels) and '.'.join(labels[index + 1:]) in wildcard:
            suffix_size = max(suffix_size, len(labels) - index)
    return '.'.join(labels[-suffix_size - 1:])


@lru_cache(maxsize=4096)
def archive_domain(host):
    name = root_domain(host) if isinstance(host, str) else ''
    return name if re.fullmatch(r'[a-z0-9_-]+(?:\.[a-z0-9_-]+)*', name, re.ASCII) else 'unclassified'
