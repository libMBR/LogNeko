import gzip
import hashlib
import io
import json
import tempfile
import unicodedata
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import shared.archive as traffic
from client.merge import MergedView
from client.tui import archive_paths, load_request, raw_view, records, wrap_details
from shared.storage import open_archive


class RequestDetails(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.stamp = datetime.now(traffic.CST).replace(hour=12, minute=0, second=0, microsecond=0)
        self.edge = dict(RequestID='selected-edge', RequestTime=self.stamp.isoformat(),
                         EdgeEndTime=(self.stamp + timedelta(seconds=1)).isoformat(),
                         RequestHost='example.net', RequestMethod='GET', RequestUrl='/selected',
                         RequestUrlQueryString='keep=full', RequestUA='Browser/1',
                         ClientIP='192.0.2.5', EdgeCacheStatus='miss', OriginIP='203.0.113.20',
                         OriginResponseStatusCode=503, EdgeResponseStatusCode=503, EdgeResponseBytes=100,
                         SecurityMatchingRules=[{'RuleID': 'rule-1', 'Action': 'observe'}])

    def archive(self, source, name, raw):
        path = Path('raw') / source / 'test-feed' / (name + '.gz')
        (self.state / path).parent.mkdir(parents=True, exist_ok=True)
        (self.state / path).write_bytes(gzip.compress(raw))
        return path

    def test_edge_object_array_and_json_lines_open_the_selected_original(self):
        other = self.edge | dict(RequestHost='other.example.net', RequestID='other')
        enc = lambda obj: json.dumps(obj).encode()
        cases = [enc(self.edge), enc([other, None, self.edge]),
                 b'\n' + enc(other) + b'\ninvalid json\n' + enc(self.edge) + b'\n']
        for index, raw in enumerate(cases):
            with self.subTest(format=index):
                path = self.archive('teo', str(index), raw)
                before = hashlib.sha256((self.state / path).read_bytes()).digest()
                shown = [r for r in records(io.BytesIO(raw), 'teo', 'example.net', True,
                                            with_index=True) if r]
                self.assertEqual(len(shown), 1)
                self.assertEqual(shown[0][4], '/selected')
                result = load_request(self.state, ('teo', 'test-feed', path, shown[0][5]))
                self.assertEqual(result['Fields'], self.edge)
                self.assertEqual(result['Archive record'], 1 if index == 0 else 3)
                self.assertEqual(hashlib.sha256((self.state / path).read_bytes()).digest(), before)

    def test_raw_enter_opens_a_packed_record_on_its_cst_event_day(self):
        db = traffic.database(self.state)
        self.addCleanup(db.close)
        tag = 'eo-mainland'
        start = self.stamp.replace(hour=0) - timedelta(days=1)
        utc_start = start.astimezone(timezone.utc)
        utc_midnight = utc_start + timedelta(hours=8)
        selected_at = utc_start + timedelta(seconds=1)
        prior_at = utc_start - timedelta(seconds=1)
        before_at = utc_midnight - timedelta(seconds=1)
        after_at = utc_midnight + timedelta(seconds=1)
        selected = self.edge | dict(RequestTime=selected_at.isoformat(), LogTime=self.stamp.isoformat())
        prior = selected | dict(RequestID='previous-day', RequestTime=prior_at.isoformat())
        before = selected | dict(RequestID='before-utc-midnight', RequestTime=before_at.isoformat(),
                                 RequestUrl='/before-utc-midnight', EdgeResponseStatusCode=200)
        after = before | dict(RequestID='after-utc-midnight', RequestTime=after_at.isoformat(),
                              RequestUrl='/after-utc-midnight')
        with redirect_stdout(io.StringIO()):
            traffic.ingest(db, self.state, 'teo', tag,
                           gzip.compress(json.dumps([prior, before, after, selected]).encode()))
            traffic.archive_edgeone(db, self.state)

        day = start.date()
        previous = day - timedelta(days=1)
        dates = (day, day)
        packed, = archive_paths(db, dates, 'teo', tag)
        previous_packed, = archive_paths(db, (previous, previous), 'teo', tag)
        self.assertTrue(packed.endswith('.jsonl.zst'))
        self.assertEqual(Path(packed).parent.parts[-3:], tuple(day.isoformat().split('-')))
        self.assertEqual(Path(previous_packed).parent.parts[-3:], tuple(previous.isoformat().split('-')))
        with open_archive(self.state, packed) as stream:
            shown = [r for r in records(stream, 'teo', 'example.net', False, with_index=True,
                                        archive_path=packed) if r]
        self.assertEqual({r[4]: r[0].isoformat() for r in shown}, {
            row['RequestUrl']: stamp.astimezone(traffic.CST).isoformat()
            for row, stamp in ((selected, selected_at), (before, before_at), (after, after_at))
        })
        selected_index = next(r[5] for r in shown if r[4] == '/selected')
        self.assertIn(selected_index, range(3))  # ordinal in the packed day, not the batch
        reference = ('teo', tag, packed, selected_index)

        win = Mock()
        win.getmaxyx.return_value = (24, 100)
        win.getch.side_effect = [10, ord('q'), ord('q')]
        with patch('client.tui.time.monotonic', return_value=0), patch('client.tui.load_request',
                                                                      wraps=load_request) as loader:
            raw_view(win, db, self.state, dates, ('teo', tag, 'example.net'), True)
        loader.assert_called_once_with(self.state, reference)
        opened = load_request(self.state, reference)
        self.assertEqual(opened['Archive record'], selected_index + 1)
        self.assertEqual(opened['Fields'], selected)

    def test_mixed_nginx_record_reference_retains_full_new_and_old_fields(self):
        stamp = self.stamp.strftime('%d/%b/%Y:%H:%M:%S %z')
        legacy = f'[{stamp}] example.net GET /legacy?q=full HTTP/2.0 200 71 0.001 127.0.0.1 "-" "Browser"\n'.encode()
        new = dict(schema='traffic-nginx-v1', time_iso8601=self.stamp.isoformat(),
                   msec=f'{int(self.stamp.timestamp())}.123', host='example.net',
                   request_method='POST', request_uri='/new?q=full', request_time='0.005',
                   status='503', bytes_sent='90', request_length='321', http_user_agent='Browser/1',
                   request_id='local-selected', eo_log_uuid='selected-edge',
                   upstream_status='502, 503', upstream_response_time='0.001, 0.004')
        raw = b'invalid\n' + legacy + json.dumps(new).encode() + b'\n'
        path = self.archive('nginx', 'mixed', raw)
        shown = [r for r in records(io.BytesIO(raw), 'nginx', 'example.net', True,
                                    with_index=True, with_request_size=True) if r]
        self.assertEqual([(r[1], r[2], r[4], r[5], r[6]) for r in shown], [(503, 90, '/new', 321, 2)])
        result = load_request(self.state, ('nginx', 'edge', path, shown[0][6]))
        self.assertEqual(result['Fields'], new)
        old = load_request(self.state, ('nginx', 'edge', path, 1))['Fields']
        self.assertEqual(old['request_uri'], '/legacy?q=full')
        self.assertEqual(old['Raw record'], legacy.decode().rstrip())

    def test_merged_references_follow_deduplication_and_origin_suppression(self):
        db = traffic.database(self.state)
        self.addCleanup(db.close)
        end = self.stamp + timedelta(seconds=1)
        stamp = end.strftime('%d/%b/%Y:%H:%M:%S %z')
        origin = f'[{stamp}] example.net GET /selected?keep=full HTTP/2.0 503 90 0.100 127.0.0.1 "-" "Browser/1"\n'.encode()
        hit = self.edge | dict(RequestID='cache-hit', RequestUrl='/cached', EdgeCacheStatus='hit',
                               EdgeResponseStatusCode=200)
        with redirect_stdout(io.StringIO()):
            traffic.ingest(db, self.state, 'teo', 'eo-mainland', gzip.compress(json.dumps([self.edge]).encode()))
            traffic.ingest(db, self.state, 'teo', 'eo-mainland', gzip.compress(json.dumps([self.edge, hit]).encode()))
            traffic.ingest(db, self.state, 'nginx', 'edge', gzip.compress(origin))
        dates = (self.stamp.date(), self.stamp.date())
        pending = hit | dict(RequestID='pending-cache-hit', RequestUrl='/pending')
        for migrated in (False, True):
            with self.subTest(migrated=migrated):
                expected = {'selected-edge', 'cache-hit'}
                if migrated:
                    with redirect_stdout(io.StringIO()):
                        traffic.archive_edgeone(db, self.state)
                        traffic.ingest(db, self.state, 'teo', 'eo-mainland',
                                       gzip.compress(json.dumps([hit, pending]).encode()))
                    expected.add('pending-cache-hit')
                view = MergedView(db, self.state, dates, '', False)
                for _ in view.scan():
                    pass
                self.assertEqual(view.merged, 1)
                self.assertEqual(view.failures, 0)
                detailed = [r for r in view.details('example.net', False, with_reference=True) if r]
                self.assertEqual([r[:7] for r in detailed], [r for r in view.details('example.net', False) if r])
                opened = {r['Fields']['RequestID']: r for r in (load_request(self.state, row[7]) for row in detailed)}
                self.assertEqual(len(detailed), len(expected))
                self.assertEqual(set(opened), expected)
                self.assertEqual({r['Source'] for r in opened.values()}, {'teo'})
                self.assertEqual(opened['selected-edge']['Fields'], self.edge)
                if migrated:
                    self.assertTrue(opened['selected-edge']['Archive'].endswith('.jsonl.zst'))
                    self.assertTrue(opened['pending-cache-hit']['Archive'].endswith('.gz'))
                errors = [r for r in view.details('example.net', True, with_reference=True) if r]
                self.assertEqual(len(errors), 1)
                self.assertEqual(load_request(self.state, errors[0][7])['Fields'], self.edge)

    def test_missing_expired_and_corrupt_records_fail_instead_of_opening_another(self):
        path = self.archive('teo', 'one', json.dumps(self.edge).encode())
        with self.assertRaises(ValueError):
            load_request(self.state, ('teo', 'feed', path, 1))
        (self.state / path).unlink()
        with self.assertRaises(OSError):
            load_request(self.state, ('teo', 'feed', path, 0))
        (self.state / path).write_bytes(b'not gzip')
        with self.assertRaises(OSError):
            load_request(self.state, ('teo', 'feed', path, 0))

    def test_wrapping_preserves_long_unicode_fields_on_narrow_terminals(self):
        text = json.dumps({'RequestUA': 'Browser/' + '长字段' * 30,
                           'RequestUrlQueryString': 'key=' + 'x' * 120}, ensure_ascii=False, indent=2)
        lines = wrap_details(text, 18)
        self.assertEqual(''.join(lines), text.replace('\n', ''))
        self.assertTrue(all(sum(2 if unicodedata.east_asian_width(c) in 'WF' else 1 for c in line) <= 18
                            for line in lines))


if __name__ == '__main__':
    unittest.main()
