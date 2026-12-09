import gzip
import hashlib
import io
import os
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import server.classic_cdn as classic_cdn
class ClassicCdnPull(unittest.TestCase):
    def setUp(self):
        state = self.enterContext(tempfile.TemporaryDirectory())
        self.state = Path(state)
        self.credentials = SimpleNamespace(targets=(('example.net', 'mainland'),), download_proxy=None)
        self.package = dict(Area='mainland', StartTime='2026-01-06 13:00:00', EndTime='2026-01-06 13:59:59',
                            LogPath='https://download.example.net/hour.gz?token=first')
        self.payload = gzip.compress(b'access log')
        self.package['FileSize'] = len(self.payload)
        self.held = False
        self.downloads = 0
        self.after_download = lambda: None
        self.proxies = []
        self.imports = []
        self.fail_import = False

        clock = self.enterContext(patch.object(classic_cdn, 'datetime', wraps=datetime))
        clock.now.return_value = datetime(2026, 1, 9, 12, 30, tzinfo=classic_cdn.CST)
        self.enterContext(patch.object(classic_cdn, 'DOWNLOAD_HOSTS', {'download.example.net'}))
        self.enterContext(patch.object(classic_cdn, 'list_packages', self.list_packages))
        self.enterContext(patch.object(classic_cdn, 'https_response', self.download))
        self.enterContext(patch.object(classic_cdn, 'collector_lock', self.lock))
        self.enterContext(patch.object(classic_cdn, 'run_collector', self.run_collector))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(redirect_stderr(io.StringIO()))

    def list_packages(self, tls, credentials, domain, area, start, end):
        self.assertFalse(self.held)
        yield self.package

    @contextmanager
    def download(self, tls, host, method, target, operation, *, proxy=None):
        self.assertFalse(self.held)
        self.downloads += 1
        self.proxies.append(proxy)
        reply = io.BytesIO(self.payload)
        reply.getheader = lambda name: str(len(self.payload))
        yield reply
        self.after_download()

    @contextmanager
    def lock(self, path):
        self.held = True
        try:
            yield ()
        finally:
            self.held = False

    def run_collector(self, state, command, *args, stdin=None, lock_fds=()):
        self.assertTrue(self.held)
        if stdin is not None:
            if self.fail_import:
                raise classic_cdn.PullError('test import failure')
            self.imports.append(gzip.decompress(stdin.read()))

    def pull(self):
        return classic_cdn.pull(None, self.credentials, self.state, 1, self.state / 'collect.lock')

    def test_failed_import_is_retried_and_rotated_url_is_not_reimported(self):
        self.fail_import = True
        self.assertTrue(self.pull())
        self.assertEqual(self.imports, [])

        self.fail_import = False
        self.assertFalse(self.pull())
        self.package['LogPath'] = self.package['LogPath'].replace('token=first', 'token=rotated')
        self.assertFalse(self.pull())
        self.assertEqual(self.imports, [b'access log'])
        self.assertEqual(self.downloads, 2)

    def test_package_archived_during_download_is_not_reimported(self):
        def record_concurrent_import():
            with closing(sqlite3.connect(self.state / 'classic-cdn.sqlite3', timeout=0)) as ledger, ledger:
                ledger.execute('INSERT INTO package VALUES (?,?,?,?)',
                               ('example.net', 'mainland', hashlib.sha256(b'/hour.gz').digest(), '2026-01-06'))

        self.after_download = record_concurrent_import
        self.assertFalse(self.pull())
        self.assertEqual(self.imports, [])

    def test_download_passes_gzip_from_start_on_inherited_descriptor(self):
        with classic_cdn.download_package(None, self.state, 'download.example.net',
                                          '/hour.gz?token=test', len(self.payload)) as stream:
            self.assertEqual(os.read(stream.fileno(), len(self.payload)), self.payload)

    def test_pull_downloads_through_configured_proxy(self):
        self.credentials.download_proxy = classic_cdn.parse_download_proxy('http://127.0.0.1:8888')
        self.assertFalse(self.pull())
        self.assertEqual(self.proxies, [self.credentials.download_proxy])
        self.assertEqual(self.imports, [b'access log'])


class ClassicCdnProxy(unittest.TestCase):

    def test_proxy_only_handles_download_and_preserves_target_and_tls_context(self):
        proxy = classic_cdn.parse_download_proxy('http://user:p%40ss@127.0.0.1:8888')
        context = object()
        connection = self.enterContext(patch('server.classic_cdn.http.client.HTTPSConnection'))
        connection.return_value.getresponse.return_value.__enter__.return_value.status = 200
        with classic_cdn.https_response(context, 'download.example.net', 'GET', '/hour.gz?test=1',
                                        'CDN download', proxy=proxy):
            pass
        connection.assert_called_once_with('127.0.0.1', 8888, context=context, timeout=30)
        connection.return_value.set_tunnel.assert_called_once_with(
            'download.example.net', 443, headers={'Proxy-Authorization': 'Basic dXNlcjpwQHNz'})
        connection.return_value.request.assert_called_once_with('GET', '/hour.gz?test=1', body=None, headers={})
        connection.reset_mock()
        credentials = classic_cdn.Credentials('test_id', 'test_key', None, 'api.example.net', (), proxy)
        reply = connection.return_value.getresponse.return_value.__enter__.return_value
        reply.read.return_value = b'{"Response":{"TotalCount":0,"DomainLogs":[]}}'
        hour = datetime(2026, 1, 6, 13, tzinfo=classic_cdn.CST)
        self.assertEqual(list(classic_cdn.list_packages(context, credentials, 'example.net', 'mainland', hour, hour)), [])
        connection.assert_called_once_with('api.example.net', 443, context=context, timeout=30)
        connection.return_value.set_tunnel.assert_not_called()

    def test_proxy_configuration_rejects_non_connect_urls_and_header_injection(self):
        for url in ('socks5://localhost:1080', 'https://localhost:443', 'http:///',
                    'http://host:65536', 'http://host:0', 'http://host:80/path', 'http://user%0d:pw@host:80',
                    'http://host:80/#fragment', 'http://host?', 'http://host\\other', 'http://host\r\n:80'):
            with self.subTest(url=url), self.assertRaises(classic_cdn.PullError):
                classic_cdn.parse_download_proxy(url)

    def test_cli_proxy_overrides_credential_file(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch('shared.config._active_path', None))
        self.enterContext(patch('shared.config._active', None))
        config = state / 'site.toml'
        config.write_text('[cdn]\naccount_id="123456"\n', encoding='utf-8')
        credentials_file = state / 'qcloud.json'
        credentials_file.write_text(json.dumps({
            'secret_id': 'test_id', 'secret_key': 'test_key',
            'domains': [{'domain': 'example.net', 'areas': ['mainland']}],
            'download_proxy': 'http://configured.example',
        }), encoding='utf-8')
        configured = classic_cdn.load_credentials(credentials_file).download_proxy
        self.assertEqual((configured.host, configured.port), ('configured.example', 80))
        args = ['server.classic_cdn.py', '--credentials', str(credentials_file), '--state', str(state),
                '--config', str(config), '--download-proxy', 'http://manual.example:8080']
        with patch('sys.argv', args), patch.object(classic_cdn, 'pull', return_value=False) as pull:
            self.assertFalse(classic_cdn.main())
        manual = pull.call_args.args[1].download_proxy
        self.assertEqual((manual.host, manual.port), ('manual.example', 8080))

    def test_credential_domains_accept_tencent_labels_with_underscores(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        credentials_file = state / 'qcloud.json'
        credentials_file.write_text(json.dumps({
            'secret_id': 'test_id', 'secret_key': 'test_key',
            'domains': [{'domain': 'App_Core.Example.NET.', 'areas': ['mainland']}],
        }), encoding='utf-8')
        credentials = classic_cdn.load_credentials(credentials_file)
        self.assertEqual(credentials.targets, (('app_core.example.net', 'mainland'),))
