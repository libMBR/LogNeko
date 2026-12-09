import csv
import gzip
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import shared.archive as traffic
from server import collector
class Aggregation(unittest.TestCase):
    def test_raw_retention_boundary(self):
        from unittest.mock import patch

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2028, 6, 1, tzinfo=traffic.CST).astimezone(tz)

        with tempfile.TemporaryDirectory() as temp, patch.object(traffic, 'datetime', Clock):
            state = Path(temp)
            db = traffic.database(state)
            try:
                paths = {}
                for age in (440, 441):
                    stamp = Clock.now(traffic.CST) - timedelta(days=age)
                    record = dict(RequestTime=stamp.isoformat(), RequestHost='example.net', RequestID=str(age),
                                  EdgeResponseBytes=10, EdgeResponseStatusCode=200)
                    traffic.ingest(db, state, 'teo', 'eo-mainland', gzip.compress(json.dumps(record).encode()))
                    path, rows, invalid = db.execute('SELECT path,rows,invalid FROM batch WHERE stored_day=?',
                                                     (Clock.now(traffic.CST).date().isoformat(),)).fetchone()
                    self.assertEqual((rows, invalid), (1, 0) if age == 440 else (0, 1))
                    with db:
                        db.execute('UPDATE batch SET stored_day=? WHERE path=?', (stamp.date().isoformat(), path))
                    paths[age] = state / path
                traffic.prune(db, state)
                self.assertTrue(paths[440].is_file())
                self.assertFalse(paths[441].exists())
                self.assertEqual(db.execute('SELECT SUM(requests) FROM daily').fetchone()[0], 1)
                self.assertEqual(db.execute('SELECT request_id FROM edge_seen').fetchall(), [('440',)])
            finally:
                db.close()

    def test_edge_rebatch_and_cst_day_boundary(self):
        midnight = datetime.now(traffic.CST).replace(hour=0, minute=0, second=0, microsecond=0)
        entries = [dict(RequestID=str(i), RequestHost='example.net', EdgeResponseBytes=5+i,
                        RequestBytes=i * 7,
                        EdgeResponseStatusCode=200 if i == 0 else 503, EdgeCacheStatus='hit' if not i else 'miss',
                        RequestTime=(midnight+timedelta(seconds=i-1)).astimezone(timezone.utc).isoformat()) for i in range(2)]
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            db = traffic.database(state)
            try:
                for records in ([entries[0]], entries, entries):
                    traffic.ingest(db, state, 'teo', 'eo-mainland', gzip.compress(json.dumps(records).encode()))
                traffic.report(db, state)
                with (state / 'reports/daily.csv').open() as stream:
                    today, yesterday = csv.DictReader(stream)
                self.assertEqual((today['period'], today['requests'], today['sent_bytes'], today['s5xx'], today['errors']),
                                 (midnight.date().isoformat(), '1', '6', '1', '1'))
                self.assertEqual((yesterday['period'],yesterday['sent_bytes'],yesterday['cache_hits']),
                                 ((midnight.date()-timedelta(days=1)).isoformat(),'5','1'))
                self.assertEqual([(row['request_bytes'], row['total_bytes'], row['request_bytes_known'])
                                  for row in (today, yesterday)], [('7', '13', '1'), ('0', '5', '1')])
                self.assertEqual(db.execute('SELECT COUNT(*) FROM batch').fetchone()[0], 2)
            finally:
                db.close()

    def test_rotation_compression_does_not_repeat_log(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            stamp = datetime.now(timezone.utc).strftime('%d/%b/%Y:%H:%M:%S %z')
            raw = f'[{stamp}] example.net GET /test HTTP/2.0 404 71 0.001 127.0.0.1 "-" "Uptime-Kuma/2"\n'.encode()
            import os
            import time
            for name,data in [('access.log.1',raw), ('access.log.2.gz',gzip.compress(raw))]:
                path = directory / name
                path.write_bytes(data)
                os.utime(path,(time.time()-3600,)*2)
            db = traffic.database(directory)
            try:
                for digest, data in collector.log_files(directory,set()):
                    traffic.ingest(db,directory,'nginx','edge',data,digest)
                self.assertEqual(db.execute('SELECT profile,requests,sent_bytes,monitor,s4xx,errors FROM daily').fetchall(),
                                 [('CN', 1, 71, 1, 1, 0)])
            finally:
                db.close()

    def test_classic_cdn_https_token_is_scheme_not_http_version(self):
        from contextlib import closing
        from client.rankings import RankingView
        stamp = datetime.now(traffic.CST).strftime('%Y%m%d%H%M%S')
        raw = (f'{stamp} 192.0.2.2 example.net /asset?x=1 156 4 1046 200 - 9 '
               '"Browser/1" "-" GET HTTPS miss 43210\n').encode()
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            with closing(traffic.database(state)) as db:
                traffic.ingest(db, state, 'qcloud', 'mainland', gzip.compress(raw), account_id='123456')
                day = datetime.now(traffic.CST).date()
                view = RankingView(db, (day, day))
                self.assertEqual(db.execute('SELECT requests,sent_bytes,errors FROM daily').fetchone(), (1, 156, 0))
                self.assertEqual(view.rows('scheme'), (('HTTPS', 1),))
                self.assertEqual(view.rows('protocol'), ())
                self.assertEqual(view.rows('full_path'), (('example.net/asset?x=1', 1),))


class SpoolTransfer(unittest.TestCase):
    def test_replayed_committed_file_is_confirmed_only_after_valid_receipt(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            origin = base / 'edge'
            spool = origin / 'spool'
            spool.mkdir(parents=True)
            raw = json.dumps(dict(RequestID='receipt-test', RequestHost='example.net',
                                  RequestTime=datetime.now(timezone.utc).isoformat(),
                                  EdgeResponseStatusCode=200, EdgeResponseBytes=17)).encode()
            digest = hashlib.sha256(raw).hexdigest()
            file = spool / f'eo-mainland--{digest}.gz'
            data = gzip.compress(raw)
            file.write_bytes(data)
            cmd = [sys.executable, '-m', 'server.collector', '--state', str(origin), 'export', 'edge']
            request = b'{"mode":"edgeone-transfer"}\n'
            for bad in (b'', b'STORED ' + b'0' * 64 + b'\n'):
                result = subprocess.run(cmd, input=request + bad, capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(file.read_bytes(), data)
            db = traffic.database(base)
            try:
                traffic.ingest(db, base, 'teo', 'eo-mainland', data, digest)
                self.assertEqual(collector._transfer(db, base, 'teo', 'edge', cmd, request), 1)
                self.assertFalse(file.exists())
                self.assertEqual(db.execute('SELECT requests,sent_bytes FROM daily').fetchall(), [(1,17)])
                archive, = db.execute('SELECT path FROM batch').fetchone()
                self.assertEqual(gzip.decompress((base / archive).read_bytes()), raw)
            finally:
                db.close()


if __name__ == '__main__':
    unittest.main()
