import sqlite3
import unittest
from collections import Counter

from client.rankings import RankBound, RankCoverage, RankingView
from shared.rollup import BOUNDED_MODES, RANK_KEYS, TOP_CAPACITY, init_rollups, record_rollup


EARLY = '2025-06-01'
LATE = '2025-06-02'


class TrafficRollup(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('''CREATE TABLE daily (
            day TEXT, source TEXT, tag TEXT, host TEXT, requests INTEGER,
            PRIMARY KEY (day, source, tag, host)
        ) WITHOUT ROWID''')

    def daily(self, day, tag, requests):
        self.db.execute('''INSERT INTO daily VALUES (?, 'nginx', ?, 'example.net', ?)
            ON CONFLICT DO UPDATE SET requests=requests+excluded.requests''', (day, tag, requests))

    def observations(self, day, tag, values, *modes):
        labels = [None] * len(RANK_KEYS)
        labels[RANK_KEYS.index('status')] = '200'
        fields = tuple(RANK_KEYS.index(mode) for mode in modes)

        def rows():
            for value in values:
                for field in fields:
                    labels[field] = value
                yield day, tuple(labels)

        with self.db:
            self.daily(day, tag, len(values))
            record_rollup(self.db, 'nginx', tag, rows())

    def view(self, first=EARLY, last=LATE):
        return RankingView(self.db, (first, last))

    def test_old_daily_rows_expose_missing_coverage_and_stay_missing_after_late_ingest(self):
        self.daily(EARLY, 'origin', 10)
        old = self.view(EARLY, EARLY)
        self.assertEqual(old.rows('status'), ())
        self.assertEqual(old.coverage('status'), RankCoverage(0, 0, 10, 0))

        init_rollups(self.db)
        self.observations(LATE, 'origin', ['HTTP/2'], 'protocol')
        self.observations(EARLY, 'origin', ['HTTP/1.1', None], 'protocol')
        early = self.view(EARLY, EARLY)
        self.assertEqual(early.coverage('status'), RankCoverage(2, 2, 12, 0))
        self.assertEqual(early.coverage('protocol'), RankCoverage(1, 2, 12, 0))
        self.assertEqual(early.rows('protocol'), (('HTTP/1.1', 1),))
        self.assertEqual(self.view(LATE, LATE).coverage('protocol'), RankCoverage(1, 1, 1, 0))
        self.assertEqual(self.view().rows('protocol'), (('HTTP/1.1', 1), ('HTTP/2', 1)))

    def test_exact_counts_merge_across_chunks_days_and_feeds(self):
        init_rollups(self.db)
        self.observations(LATE, 'origin', ['304'] * 4097 + ['504'], 'status')
        self.observations(LATE, 'edge', ['304', '200'], 'status')
        self.observations(EARLY, 'origin', ['304', '200'], 'status')
        view = self.view()
        self.assertEqual(view.rows('status'), (('304', 4099), ('200', 2), ('504', 1)))
        self.assertEqual(view.bounds('status', limit=2), (RankBound('304', 4099, 4099), RankBound('200', 2, 2)))
        self.assertEqual(view.coverage('status'), RankCoverage(4102, 4102, 4102, 0))

    def test_bounded_counts_cover_evictions_and_missing_candidates_across_scopes(self):
        init_rollups(self.db)
        first = ['a-hot'] + [f'z{i:03}' for i in range(TOP_CAPACITY)]
        late = ['a-hot'] * 20
        last_scope = ['a-hot'] + [f'y{i:03}' for i in range(TOP_CAPACITY)]
        actual = Counter(first + late + last_scope)
        self.observations(EARLY, 'origin', first, *BOUNDED_MODES)
        self.observations(LATE, 'edge', last_scope, *BOUNDED_MODES)
        self.observations(EARLY, 'origin', late, *BOUNDED_MODES)
        indexed = sum(actual.values())
        for mode in sorted(BOUNDED_MODES):
            with self.subTest(mode=mode):
                view = self.view()
                early = self.view(EARLY, EARLY)
                self.assertEqual(len(early.rows(mode)), TOP_CAPACITY)
                self.assertEqual(early.bounds(mode, limit=1), (RankBound('a-hot', 20, 21),))
                self.assertEqual(view.rows(mode, limit=1), (('a-hot', 20),))
                self.assertEqual(view.bounds(mode, limit=1), (RankBound('a-hot', 20, 22),))
                coverage = view.coverage(mode)
                self.assertEqual(coverage, RankCoverage(indexed, indexed, indexed, 2))
                rows = view.bounds(mode)
                for label, lower, upper in rows:
                    self.assertLessEqual(lower, actual[label])
                    self.assertLessEqual(actual[label], upper)
                missing = set(actual) - {label for label, *_ in rows}
                self.assertEqual(missing, {'z000'})
                self.assertLessEqual(max((actual[label] for label in missing), default=0), coverage.omitted)

    def test_expanding_older_sketch_preserves_missing_candidate_bounds(self):
        init_rollups(self.db)
        mode = 'ua'
        with self.db:
            self.daily(EARLY, 'origin', 1000)
            self.db.execute('INSERT INTO rank_coverage VALUES (?,?,?,?)', (EARLY, 'nginx', 'origin', 1000))
            self.db.execute('INSERT INTO rank_counts VALUES (?,?,?,?,?,?,?)',
                            (mode, EARLY, 'nginx', 'origin', 'old-hot', 900, 0))
            self.db.execute('INSERT INTO rank_samples VALUES (?,?,?,?,?,?)',
                            (mode, EARLY, 'nginx', 'origin', 1000, 100))
        self.observations(EARLY, 'origin', ['reappeared'], mode)
        rows = {r.label: r for r in self.view().bounds(mode)}
        self.assertEqual(rows['reappeared'], RankBound('reappeared', 1, 101))
        self.assertEqual(self.view().coverage(mode).omitted, 100)
        self.assertEqual(TOP_CAPACITY, 512)


if __name__ == '__main__':
    unittest.main()
