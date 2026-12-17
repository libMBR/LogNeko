import gzip
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path

import shared.archive as traffic
from shared.storage import open_archive
from client.tui import records


class NginxLogs(unittest.TestCase):
    def setUp(self):
        self.stamp = datetime.now(traffic.CST).replace(microsecond=123000)
        self.row = dict(schema='traffic-nginx-v1', time_iso8601=self.stamp.isoformat(timespec='seconds'),
                        msec=f'{int(self.stamp.timestamp())}.123', host='Example.NET',
                        request_method='GET', request_uri='/path?q=private#part', status='503',
                        bytes_sent='420', request_time='0.003', http_user_agent='Uptime-Kuma/2 "quoted" \\ 中文',
                        request_length='600',
                        request_id='0123456789abcdef0123456789abcdef', eo_log_uuid='edge-42',
                        peer_addr='203.0.113.1', upstream_status='502, 503', upstream_response_time='0.001, 0.002')

    def encoded(self, row=None):
        return json.dumps(self.row if row is None else row, ensure_ascii=False).encode() + b'\n'

    def test_structured_metadata_and_milliseconds_survive_parsing(self):
        row = traffic.nginx_record(self.encoded())
        self.assertEqual((row['request_id'], row['eo_log_uuid'], row['peer_addr']),
                         (self.row['request_id'], 'edge-42', '203.0.113.1'))
        self.assertEqual((row['http_user_agent'], row['upstream_status'], row['upstream_response_time']),
                         (self.row['http_user_agent'], '502, 503', '0.001, 0.002'))
        self.assertEqual(traffic.nginx_time(row), self.stamp)
        shown = [r for r in records(io.BytesIO(self.encoded()), 'nginx', 'example.net', True) if r]
        self.assertEqual(shown, [(self.stamp, 503, 420, 'GET', '/path')])

    def test_filtered_mixed_archive_keeps_matching_hosts_and_skips_invalid_json_hosts(self):
        stamp = self.stamp.strftime('%d/%b/%Y:%H:%M:%S %z')
        legacy = (f'[{stamp}] Example.NET. GET /old?q=1 HTTP/2.0 '
                  '200 71 0.001 127.0.0.1 "-" "Browser"\n').encode()
        missing_host = self.row.copy()
        del missing_host['host']
        raw = legacy.replace(b'Example.NET.', b'unrelated.test') + legacy
        for row in (self.row | dict(host='unrelated.test'), self.row | dict(host='bad host'),
                    self.row | dict(host=None), self.row | dict(host=['example.net']), missing_host,
                    self.row | dict(host='Example.NET.')):
            raw += self.encoded(row)
        shown = [r for r in records(io.BytesIO(raw), 'nginx', 'example.net', False) if r]
        self.assertEqual(shown, [(self.stamp.replace(microsecond=0), 200, 71, 'GET', '/old'),
                                 (self.stamp, 503, 420, 'GET', '/path')])

    def test_mixed_archive_counts_origin_attempts_and_retains_raw_fields(self):
        stamp = self.stamp.strftime('%d/%b/%Y:%H:%M:%S %z')
        legacy = f'[{stamp}] example.net GET /old HTTP/2.0 408 71 0.001 127.0.0.1 "-" "Browser"\n'.encode()
        second = self.row | dict(request_id='fedcba9876543210fedcba9876543210', request_length='0')
        invalid = self.row | dict(msec='nan')
        raw = legacy + self.encoded() + self.encoded(second) + self.encoded(invalid)
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            db = traffic.database(state)
            try:
                with redirect_stdout(io.StringIO()):
                    traffic.ingest(db, state, 'nginx', 'edge', gzip.compress(raw))
                self.assertEqual(db.execute('''SELECT requests,sent_bytes,s4xx,s5xx,monitor,errors,
                    request_bytes,total_bytes,request_bytes_known FROM daily''').fetchall(),
                    [(3, 911, 1, 2, 2, 3, 600, 1511, 2)])
                path, count, failed = db.execute('SELECT path,rows,invalid FROM batch').fetchone()
                self.assertEqual((count, failed), (3, 1))
                with open_archive(state, path, db=db) as stream:
                    self.assertEqual(stream.read(), raw)
                self.assertEqual(db.execute('SELECT COUNT(*) FROM edge_seen').fetchone()[0], 0)
            finally:
                db.close()

    def test_invalid_structured_rows_are_rejected_individually(self):
        variants = [dict(schema='traffic-nginx-v99'), dict(status=True), dict(bytes_sent=-1),
                    dict(msec='NaN'), dict(msec='999999999999.000'), dict(host='bad host'),
                    dict(request_id=None), dict(http_user_agent=['invalid'])]
        for changes in variants:
            with self.subTest(changes=changes):
                self.assertIsNone(traffic.nginx_record(self.encoded(self.row | changes)))
        raw = b'{invalid json}\n' + self.encoded(self.row | dict(status='200'))
        parsed = list(traffic.nginx_rows(raw))
        self.assertIsNone(parsed[0])
        self.assertEqual((parsed[1][0], parsed[1][3]), (self.stamp, 200))


if __name__ == '__main__':
    unittest.main()
