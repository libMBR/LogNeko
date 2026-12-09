#!/usr/bin/env python3
"""Exercise the node's actual HTTPS vhost. Probe batches do not count as traffic."""
import argparse
import gzip
import hashlib
import http.client
import json
import secrets
import socket
import ssl
import time
from contextlib import closing
from pathlib import Path

from server.receiver import load_credentials
from shared.config import load_config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--profile')
    mode.add_argument('--local', action='store_true',
                      help='Select the local receiver smoke profile.')
    parser.add_argument('--via-edge', action='store_true',
                        help='verify signed delivery through the public accelerated hostname')
    parser.add_argument('--address')
    parser.add_argument('--credentials', type=Path)
    args = parser.parse_args()
    config = load_config(args.config)
    profile = config['archive']['local_node'] if args.local else (args.profile or config['smoke']['profile'])
    settings = config['smoke'].get(profile)
    receiver = config['receiver'].get(profile)
    if profile == 'limits' or not isinstance(settings, dict) or not isinstance(receiver, dict):
        parser.error(f'Unknown smoke profile {profile!r}.')
    host, address, port, feed = (settings[key] for key in ('host', 'address', 'port', 'feed'))
    timeout = config['smoke']['timeout_seconds']
    if args.via_edge:
        if not settings['allow_via_edge']:
            parser.error('--via-edge applies only to the public HTTPS profile')
        if args.address:
            parser.error('Address override prohibited in the selected mode.')
        address = host
    elif args.address:
        if not settings['allow_address_override'] and args.address != address:
            parser.error('Address override prohibited in the selected mode.')
        address = args.address
    path = receiver['path']
    try:
        secret = load_credentials(args.credentials or Path(receiver['credentials']))[feed]
    except (OSError, ValueError, KeyError):
        parser.error('cannot load receiver credentials')
    nonce = secrets.token_hex(8)
    ts = str(int(time.time()))
    digest = hashlib.md5(f'{path}-{ts}-{nonce}-{secret}'.encode(), usedforsecurity=False).hexdigest()
    target = f'{path}?access_key={feed}&auth_key={ts}-{nonce}-{digest}'
    raw = json.dumps([{'RequestHost': '-', 'RequestID': '-', 'Probe': nonce}]).encode()
    context = ssl.create_default_context()

    def send(url, body, encoding, expected):
        headers = {'Content-Type': 'application/json', 'Content-Encoding': encoding}
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        with closing(conn), socket.create_connection((address, port), timeout=timeout) as sock:
            conn.sock = context.wrap_socket(sock, server_hostname=host)
            conn.request('POST', url, body, headers)
            with conn.getresponse() as reply:
                if reply.status != expected:
                    raise RuntimeError(f'unexpected HTTP {reply.status}, expected {expected}')
                if expected == 200 and json.loads(reply.read())['respCode'] != 0:
                    raise RuntimeError('unexpected receiver response')

    send(path, raw, 'identity', 403)
    bad_digest = ('0' if digest[0] != '0' else '1') + digest[1:]
    send(target.replace(digest, bad_digest), raw, 'identity', 403)
    send(target, b'not gzip', 'gzip', 400)
    send(target, raw, 'identity', 200)
    send(target, gzip.compress(raw), 'gzip', 200)
    print(f'HTTPS auth=403 bad_signature=403 invalid_gzip=400 plain=200 duplicate_gzip=200 batch={hashlib.sha256(raw).hexdigest()}')


if __name__ == '__main__':
    main()
