import curses
import sqlite3
import unittest
from datetime import date

from client.period import choose_period, date_choices


class Keyboard:
    def __init__(self, *keys):
        self.keys = iter(keys)

    def getch(self):
        return next(self.keys)


class PeriodTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('CREATE TABLE daily (day TEXT PRIMARY KEY) WITHOUT ROWID')

    def test_presets_at_calendar_boundaries(self):
        cases = (
            ('2024-03-04', ('2024-02-27', '2024-03-04', '2024-02-04', '2024-03-01',
                            '2023-03-06', '2024-01-01', '2024-03-04')),
            ('2023-12-31', ('2023-12-25', '2023-12-25', '2023-12-02', '2023-12-01',
                            '2023-01-01', '2023-01-01', '2023-12-31')),
        )
        for now, starts in cases:
            with self.subTest(today=now):
                today = date.fromisoformat(now)
                self.assertEqual(date_choices(self.db, today),
                                 tuple((date.fromisoformat(start), today) for start in starts))

    def test_all_available_uses_real_bounds_including_forward_days(self):
        self.db.executemany('INSERT INTO daily (day) VALUES (?)',
                            [('2024-02-29',), ('2025-01-01',), ('2022-12-31',)])
        today = date(2024, 3, 4)
        self.assertEqual(date_choices(self.db, today)[-1], (date(2022, 12, 31), date(2025, 1, 1)))

    def test_navigation_starts_at_the_current_preset(self):
        today = date(2024, 3, 4)
        current = (date(2024, 2, 4), today)
        win = Keyboard(curses.KEY_NPAGE, ord('k'), 10)
        def ask(*_):
            self.fail('Selecting a preset opened the custom prompt')

        self.assertEqual(choose_period(win, self.db, current, lambda *_: 3, ask, today=today),
                         (date(2023, 3, 6), today))

    def test_custom_can_be_corrected_after_invalid_input(self):
        messages = []
        def draw(rows, pos, message):
            messages.append((rows[pos], message))
            return 3

        values = iter(('2024-02-30', '2024-03-01..2024-02-29', '2024-02-29..2024-03-01'))
        win = Keyboard(10, curses.KEY_ENTER, 13)
        result = choose_period(win, self.db, (date(2024, 2, 1), date(2024, 2, 2)),
                               draw, lambda *_: next(values), today=date(2024, 3, 4))
        self.assertEqual(result, (date(2024, 2, 29), date(2024, 3, 1)))
        self.assertEqual(messages[0], ('Custom…', ''))
        for label, message in messages[1:]:
            self.assertEqual(label, 'Custom…')
            self.assertIn('YYYY-MM-DD', message)

    def test_cancelled_custom_prompt_returns_to_menu(self):
        today = date(2024, 3, 4)
        current = (date(2024, 2, 27), today)
        for last_keys, expected in (((27,), None), ((curses.KEY_HOME, 10), current)):
            with self.subTest(expected=expected):
                win = Keyboard(curses.KEY_END, 10, *last_keys)
                self.assertEqual(choose_period(win, self.db, current, lambda *_: 3,
                                               lambda *_: None, today=today), expected)
