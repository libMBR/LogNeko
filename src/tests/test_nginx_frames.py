import gzip
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from client.dashboard import _archive_records
from client.merge import MergedView
from client.tui import load_request
from server import collector
from shared import archive, nginx_frames
from shared.layout import migrate_layout, raw_batch_path
from shared.storage import read_archive


class NginxRotations(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = self.enterContext(closing(archive.database(self.state)))
        self.now = datetime.now(archive.CST)
        self.day = self.now.date().isoformat()
        self.rows = [dict(schema='traffic-nginx-v1', time_iso8601=self.now.isoformat(), msec='',
                          host='example.net', request_method='GET', request_uri=f'/{i}', status=200,
                          bytes_sent=15, request_time='0.01', http_user_agent='Browser', request_id=str(i),
                          eo_log_uuid='', request_length=20) for i in range(3)]
        first, second, third = (json.dumps(row).encode() for row in self.rows)
        self.raw = first + b'\r\ninvalid\n' + second + b'\n' + third
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.data = gzip.compress(self.raw, mtime=0)
        self.enterContext(patch.object(nginx_frames, 'FRAME_BYTES', len(first) + 10))

    def legacy(self, tag='edge'):
        path = raw_batch_path('nginx', tag, self.day, self.digest).as_posix()
        archive.save(self.state / path, self.data)
        with self.db:
            self.db.execute('INSERT INTO batch VALUES (?,?,?,?,?,?,?,?,?)',
                            ('nginx', tag, self.digest, self.day, path, hashlib.sha256(self.data).hexdigest(),
                             len(self.data), 3, 1))
        return self.state / path

    def test_export_to_collector_replay_and_cross_frame_details(self):
        logs = self.state / 'logs'
        logs.mkdir()
        for name, data in (('access.log.1', self.raw), ('access.log.2.gz', self.data)):
            file = logs / name
            file.write_bytes(data)
            os.utime(file, (1, 1))
        cmd = [sys.executable, '-m', 'server.collector', '--logs', str(logs), 'export', 'edge']
        for known in ([], [self.digest]):
            request = json.dumps(dict(mode='nginx', known=known)).encode() + b'\n'
            collector._transfer(self.db, self.state, 'nginx', 'edge', cmd, request)
        self.assertEqual(self.db.execute('SELECT hash,rows,invalid FROM batch').fetchall(), [(self.digest, 3, 1)])
        path, = self.db.execute('SELECT path FROM batch').fetchone()
        self.assertEqual(self.db.execute('SELECT first_record FROM nginx_frame ORDER BY ordinal').fetchall(),
                         [(0,), (2,), (3,)])
        self.assertEqual(read_archive(self.state, path), self.raw)
        self.assertEqual(load_request(self.state, ('nginx', 'edge', path, 3))['Fields'], self.rows[2])
        self.assertEqual(b''.join(_archive_records(self.state, 'nginx', self.digest, path)), self.raw)
        dates = self.now.date(), self.now.date()
        view = MergedView(self.db, self.state, dates, '', False)
        list(view.scan())
        details = [row for row in view.details('example.net', False, with_reference=True) if row]
        self.assertEqual(sorted(row[-1][-1] for row in details), [0, 2, 3])
        self.assertEqual(archive.recount_errors(self.db, self.state, dry_run=True)['covered_requests'], 3)
        self.assertEqual(archive.recount_bytes(self.db, self.state, dry_run=True)['total_bytes'], 105)
        self.assertEqual(archive.backfill_rankings(self.db, self.state, rebuild=True)['indexed'], 3)
        self.assertEqual(migrate_layout(self.db, self.state, dry_run=True)['source_files'], 0)
        with self.db:
            expired = self.now.date() - timedelta(days=archive.retention_days() + 1)
            self.db.execute('UPDATE batch SET stored_day=?', (expired.isoformat(),))
        archive.prune(self.db, self.state)
        self.assertFalse((self.state / path).exists())
        self.assertEqual(self.db.execute('SELECT * FROM nginx_frame').fetchall(), [])
        self.assertFalse(archive.ingest(self.db, self.state, 'nginx', 'edge', self.data))

    def test_readonly_preview_migration_and_rerun_from_legacy_schema(self):
        old = self.legacy()
        self.db.execute('DROP TABLE nginx_frame')
        before = tuple(self.db.iterdump())
        uri = (self.state / 'traffic.sqlite3').as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True)) as db:
            preview = nginx_frames.compact_nginx(db, self.state, dry_run=True)
        self.assertEqual(tuple(self.db.iterdump()), before)
        self.assertEqual((preview['frames'], preview['records']), (3, 4))
        self.assertEqual(old.read_bytes(), self.data)
        self.assertEqual(nginx_frames.compact_nginx(self.db, self.state), preview)
        self.assertFalse(old.exists())
        path, checksum, size = self.db.execute('SELECT path,compressed_hash,bytes FROM batch').fetchone()
        self.assertEqual(read_archive(self.state, path, self.digest, checksum, size), self.raw)
        self.assertEqual(load_request(self.state, ('nginx', 'edge', path, 2))['Fields'], self.rows[1])
        self.assertEqual(nginx_frames.compact_nginx(self.db, self.state)['batches'], 0)
        self.assertFalse(archive.ingest(self.db, self.state, 'nginx', 'edge', self.data))

    def test_failed_validation_or_publication_keeps_old_files_and_retry_is_safe(self):
        good = self.legacy()
        bad = self.legacy('other')
        for data, key in ((None, 'missing'), (self.data[:-1], 'errors')):
            if data is None:
                bad.unlink()
            else:
                bad.write_bytes(data)
            report = nginx_frames.compact_nginx(self.db, self.state)
            self.assertEqual(report[key], 1)
            self.assertEqual(good.read_bytes(), self.data)
            self.assertFalse(list(self.state.rglob('*.zst')))
        bad.write_bytes(self.data)

        def authorize(action, table, *args):
            if action == sqlite3.SQLITE_INSERT and table == 'nginx_frame':
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        self.db.set_authorizer(authorize)
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                nginx_frames.compact_nginx(self.db, self.state)
        finally:
            self.db.set_authorizer(None)
        self.assertEqual(good.read_bytes(), self.data)
        self.assertEqual(bad.read_bytes(), self.data)
        self.assertEqual(self.db.execute("SELECT count(*) FROM batch WHERE path LIKE '%.gz'").fetchone(), (2,))
        self.assertEqual(nginx_frames.compact_nginx(self.db, self.state)['batches'], 2)
        self.assertEqual(self.db.execute('SELECT count(*) FROM archive_gc').fetchone(), (0,))
        self.assertFalse(list(self.state.rglob('*.gz')))

    def test_bad_digest_or_overlong_line_never_publishes_a_batch(self):
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            archive.ingest(self.db, self.state, 'nginx', 'edge', self.data, '0' * 64)
        with patch.object(nginx_frames, 'MAX_LOG', 8), self.assertRaisesRegex(ValueError, 'record'):
            archive.ingest(self.db, self.state, 'nginx', 'edge', gzip.compress(b'ab\n123456789'))
        for table in ('batch', 'nginx_frame', 'daily'):
            self.assertEqual(self.db.execute(f'SELECT count(*) FROM {table}').fetchone(), (0,))
        self.assertFalse(list(self.state.rglob('*.zst')))
