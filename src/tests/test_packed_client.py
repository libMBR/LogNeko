import gzip
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from client.dashboard import ScanProgress, load_dashboard, recent_requests
from client.filter import FilterError, Group, Rule
from client.merge import MergedView
from client.query import FilteredView
from client.tui import archive_paths, load_request, raw_view
from shared import archive, config, storage
from shared.qcloud_blocks import compact_qcloud


HOST = 'example.net'
STREAM = ('qcloud', 'mainland')
ACCOUNT = '123456'
FILTER = Group('AND', (Rule('qcloud:Raw record', 'contains', ('sample=1',)),))


class PackedClient(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        settings = self.state / 'site.toml'
        settings.write_text(f'[archive]\nretention_days = 3\n[cdn]\naccount_id = "{ACCOUNT}"\n', encoding='utf-8')
        self.enterContext(patch.object(config, '_active', config.load_config(settings)))
        self.db = self.enterContext(closing(archive.database(self.state)))
        stamp = datetime.now(archive.CST).replace(hour=12, minute=0, second=0, microsecond=0)
        self.dates = (stamp.date(), stamp.date())

        def row(time, uri, status, cache='miss', ending='\n'):
            return (f'{time:%Y%m%d%H%M%S} 192.0.2.9 {HOST} {uri} 12 1 2 {status} "-" 0 "Example agent" '
                    f'"-" GET HTTP/1.1 {cache}{ending}').encode()

        good = row(stamp, '/ok?sample=1', 200, 'hit')
        previous = row(stamp - timedelta(days=1), '/previous', 200)
        malformed = f'{stamp:%Y%m%d%H%M%S} malformed\n'.encode()
        timeout = row(stamp + timedelta(seconds=1), '/slow?sample=1', 408, ending='\r\n')
        self.last = row(stamp + timedelta(seconds=2), '/asset%20name?sample=1#fragment', 502, ending='')
        self.block_bytes = max(map(len, (good, previous, malformed, timeout, self.last)))
        self.today_raw = good + malformed + timeout + self.last
        with redirect_stdout(StringIO()):
            archive.ingest(self.db, self.state, *STREAM, gzip.compress(good + previous + malformed + timeout + self.last))
        self.receipt, = self.db.execute('SELECT path FROM batch').fetchone()
        self.part, = archive_paths(self.db, self.dates, *STREAM)

    def reader(self):
        return closing(sqlite3.connect((self.state / 'traffic.sqlite3').as_uri() + '?mode=ro', uri=True))

    def pack(self):
        compact_qcloud(self.db, self.state, ACCOUNT, block_bytes=self.block_bytes)
        for path in (self.receipt, self.part):
            self.assertFalse((self.state / path).exists())

    def merged(self, db):
        view = MergedView(db, self.state, self.dates, HOST, False)
        list(view.scan())
        return view

    def filtered(self, db):
        return FilteredView(db, self.state, self.dates, STREAM[0], HOST, FILTER)

    def request_text(self, db, *, errors=False, error_only=False):
        screen = Mock()
        screen.getmaxyx.return_value = (12, 100)
        screen.getch.return_value = ord('q')
        with patch('client.tui.time', Mock(monotonic=lambda: 0)):
            raw_view(screen, db, self.state, self.dates, (*STREAM, HOST), errors, error_only=error_only)
        return '\n'.join(call.args[2] for call in screen.addstr.call_args_list)

    def test_request_lists_and_existing_references_survive_compaction(self):
        with self.reader() as db:
            before = self.merged(db)
            old_rows = [row for row in before.details(HOST, False, with_reference=True) if row is not None]
            receipt_ref = (*STREAM, self.receipt, 4)
            receipt_record = load_request(self.state, receipt_ref)
        self.pack()

        with self.reader() as db:
            self.assertEqual(list(archive_paths(db, self.dates, *STREAM)), [self.part])
            merged = self.merged(db)
            rows = [row for row in merged.details(HOST, False, with_reference=True) if row is not None]
            self.assertEqual(rows, old_rows)
            self.assertEqual([(row[1], row[4], row[-1][-1]) for row in rows],
                             [(200, '/ok', 0), (408, '/slow', 2), (502, '/asset%20name', 3)])
            self.assertEqual(merged.rows, [('merged', 'all', HOST, 3, 36, 1, 1, 0)])
            self.assertEqual(merged.error_totals, {HOST: 2})
            self.assertEqual(merged.cache_counts, {('merged', 'all', HOST): (1, 3)})
            self.assertEqual(merged.failures, 0)
            self.assertEqual(load_request(self.state, receipt_ref), receipt_record)
            record = load_request(self.state, old_rows[-1][-1])
            self.assertEqual(record['Archive record'], 4)
            self.assertEqual(record['Fields']['Raw record'], self.last.decode())

            union = self.request_text(db, error_only=True)
            self.assertIn('1/2 requests', union)
            self.assertIn('/slow', union)
            self.assertIn('/asset%20name', union)
            self.assertNotIn('/ok', union)
            five = self.request_text(db, errors=True)
            self.assertIn('1/1 requests', five)
            self.assertIn('/asset%20name', five)
            self.assertNotIn('/slow', five)

            filtered = self.filtered(db)
            list(filtered.scan())
            details = [row for row in filtered.details(HOST, *STREAM, error_only=True) if row is not None]
            self.assertEqual([(row[1], row[-1]) for row in details], [(408, rows[1][-1]), (502, rows[2][-1])])
            progress = ScanProgress()
            recent = [row for row in recent_requests(db, self.state, self.dates, progress=progress) if row is not None]
            self.assertEqual([(row.status, row.url) for row in recent], [
                (502, 'https://example.net/asset%20name'), (408, 'https://example.net/slow'),
                (200, 'https://example.net/ok'),
            ])
            self.assertEqual((progress.files, progress.records_parsed, progress.failures), (1, 4, 0))
            stats = load_dashboard(db, self.dates)
            self.assertEqual((stats.requests, stats.total_bytes, stats.errors, stats.cache_hits), (3, 36, 2, 1))

    def assert_unreadable(self):
        with self.assertRaises((OSError, ValueError)):
            load_request(self.state, (*STREAM, self.part, 0))
        with self.reader() as db:
            progress = ScanProgress()
            self.assertFalse(any(recent_requests(db, self.state, self.dates, progress=progress)))
            self.assertEqual((progress.files, progress.failures), (1, 1))
            merged = self.merged(db)
            self.assertFalse(any(merged.details(HOST, False)))
            self.assertEqual(merged.failures, 1)
            filtered = self.filtered(db)
            with self.assertRaisesRegex(FilterError, 'Cannot read qcloud/mainland archive'):
                list(filtered.scan())
            self.assertFalse(filtered.done)
            self.assertEqual(filtered.rows, [])
            text = self.request_text(db)
            self.assertIn('1 read failures', text)
            self.assertIn('0/0 requests', text)

    def test_corrupt_packed_block_does_not_fall_back_to_stale_gzip(self):
        self.pack()
        block, = self.db.execute('SELECT block_path FROM qcloud_span WHERE ref_path=? ORDER BY ordinal DESC LIMIT 1',
                                 (self.part,)).fetchone()
        (self.state / block).write_bytes(b'broken frame')
        stale = self.state / self.part
        stale.parent.mkdir(parents=True, exist_ok=True)
        stale.write_bytes(gzip.compress(self.today_raw))
        self.assert_unreadable()

    def test_logical_archive_over_limit_fails_even_for_first_record(self):
        self.pack()
        with patch.object(storage, 'MAX_LOG', 2 * self.block_bytes):
            self.assert_unreadable()
