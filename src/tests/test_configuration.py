import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from unittest.mock import patch
from datetime import date, datetime, timedelta

from shared import archive, config
from client.period import date_choices
from server import collector, receiver


class SiteConfiguration(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(config, '_active_path', None))
        self.enterContext(patch.object(config, '_active', None))
        config.origin_nodes.cache_clear()
        self.addCleanup(config.origin_nodes.cache_clear)

    def site(self, text):
        path = self.directory / 'site.toml'
        path.write_text(text, encoding='utf-8')
        return path

    def test_site_settings_change_query_period_retention_and_origin_mapping(self):
        path = self.site('[client]\ndays=3\n[archive]\nretention_days=10\n'
                         '[nodes.edge]\norigin_addresses=["192.0.2.9"]\n')
        config.configure(path)
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('CREATE TABLE daily(day TEXT)')
        today = date(2026, 12, 8)
        self.assertEqual(date_choices(db, today)[0], (date(2026, 12, 6), today))
        self.assertEqual(config.origin_nodes().get('192.0.2.9'), 'edge')
        self.assertNotIn('203.0.113.20', config.origin_nodes())
        fields = ('example.net', 5, 200, today)
        self.assertIsNotNone(archive._event_bucket(datetime(2026, 11, 28, tzinfo=archive.CST), *fields))
        self.assertIsNone(archive._event_bucket(datetime(2026, 11, 27, tzinfo=archive.CST), *fields))

    def test_environment_selection_and_explicit_file_precedence(self):
        first = self.site('[client]\ndays=2\n')
        second = self.directory / 'other.toml'
        second.write_text('[client]\ndays=4\n', encoding='utf-8')
        os.environ['LOGNEKO_CONFIG'] = str(first)
        self.assertEqual(config.load_config()['client']['days'], 2)
        config.configure(second)
        self.assertEqual(config.get_config()['client']['days'], 4)
        self.assertEqual(config.config_path(), second.resolve())

    def test_site_node_names_replace_example_receivers_and_exporter(self):
        path = self.site('[archive]\nlocal_node="central"\nedge_node="border"\n'
                         '[nodes.central]\nhostname="central.example.net"\n'
                         '[nodes.border]\naddress="192.0.2.60"\n'
                         '[nodes.backend]\naddress="192.0.2.61"\n'
                         '[deployment.roles.backend]\nexport=true\ncollector=false\n'
                         '[receiver.border]\nport=9451\n')
        settings = config.load_config(path)
        self.assertEqual(set(settings['nodes']), {'central', 'border', 'backend'})
        self.assertEqual(set(settings['deployment']['roles']), {'central', 'border', 'backend'})
        self.assertEqual(settings['receiver']['profile'], 'central')
        self.assertEqual(settings['receiver']['border']['port'], 9451)
        self.assertEqual(settings['smoke']['profile'], 'border')
        self.assertEqual(settings['cloud_delivery']['receiver_profile'], 'border')

    def test_invalid_operational_limits_are_rejected(self):
        for text in ('[client]\ndays=0\n', '[archive]\nretention_days="10"\n',
                     '[cdn]\ndays=31\n', '[transfer]\nattempts=0\n',
                     '[cdn]\nblock_bytes=4194305\n', '[cdn]\nzstd_level=23\n',
                     '[receiver.edge]\nport=65536\n', '[archive]\nlocal_node="unknown"\n'):
            with self.subTest(config=text), self.assertRaises(ValueError):
                config.load_config(self.site(text))

    def test_ssh_uses_configured_node_and_identity(self):
        path = self.site('[ssh]\nexport_user="reader"\ncollector_key="archive-key"\n'
                         '[nodes.edge]\naddress="192.0.2.9"\n')
        config.configure(path)
        command = collector.ssh_command(self.directory, 'edge')
        self.assertIn('reader@192.0.2.9', command)
        self.assertIn(str(self.directory / 'archive-key'), command)
        self.assertIn('StrictHostKeyChecking=yes', command)


class ConfiguredReceiver(unittest.TestCase):
    def test_custom_endpoint_authentication_and_duplicate_gzip_preserve_one_object(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        limits = config.load_config(config._BUNDLED)['receiver']['limits']
        endpoint = '/configured/logs'
        secret = 'a' * 32
        server = receiver.ReceiverServer(('127.0.0.1', 0), {'test-feed': secret}, directory,
                                         endpoint, limits)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        timestamp = str(int(time.time()))
        nonce = 'nonce'
        digest = hashlib.md5(f'{endpoint}-{timestamp}-{nonce}-{secret}'.encode(),
                             usedforsecurity=False).hexdigest()
        target = f'{endpoint}?access_key=test-feed&auth_key={timestamp}-{nonce}-{digest}'
        body = json.dumps({'RequestHost': 'example.net', 'Probe': True}).encode()

        def send(path, payload, encoding='identity'):
            with closing(http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=2)) as connection:
                connection.request('POST', path, payload, {'Content-Type': 'application/json',
                                                          'Content-Encoding': encoding})
                response = connection.getresponse()
                response.read()
                return response.status

        self.assertEqual(send(endpoint, body), 403)
        self.assertEqual(send(target.replace(endpoint, '/wrong'), body), 404)
        self.assertEqual(send(target, b'bad gzip', 'gzip'), 400)
        self.assertEqual(send(target, body), 200)
        self.assertEqual(send(target, gzip.compress(body), 'gzip'), 200)
        paths = list(directory.glob('*.gz'))
        self.assertEqual(len(paths), 1)
        self.assertEqual(gzip.decompress(paths[0].read_bytes()), body)
