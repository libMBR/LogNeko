import base64
import curses
import io
import itertools
import json
import sqlite3
import unittest
from datetime import date
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from client.tui import (ChromeColors, draw_request_row, duration_tone, field_tone, raw_view, records,
                         request_layout, request_line, request_view, tab_choice, viewer)


class Screen:
    def __init__(self, keys, width=80, height=12):
        self.keys = iter(keys)
        self.width = width
        self.height = height
        self.frames = []
        self.spans = []

    def getmaxyx(self):
        return self.height, self.width

    def erase(self):
        self.spans = []

    def addstr(self, y, x, text, attr):
        self.spans.append((y, x, text, attr))

    def chgat(self, y, x, count, attr):
        self.addstr(y, x, line_at(self.spans, y, self.width)[x:x + count], attr)

    def timeout(self, _):
        pass

    def refresh(self):
        pass

    def getch(self):
        self.frames.append(self.spans.copy())
        return next(self.keys)


def sites(frame):
    return [text.split()[0] for y, _, text, _ in frame if 3 <= y < 10]


def line_at(frame, row, width):
    cells = [' '] * width
    for y, x, text, _ in frame:
        if y == row:
            cells[x:x + len(text)] = text[:max(0, width - x)]
    return ''.join(cells)


class PanelUI(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('''CREATE TABLE daily(day, source, tag, host, requests, sent_bytes, s4xx, s5xx, errors,
                                              cache_hits, total_bytes, request_bytes_known)''')
        self.db.execute('CREATE TABLE error_policy (id INTEGER PRIMARY KEY, version INTEGER NOT NULL)')
        self.db.execute('INSERT INTO error_policy VALUES (1, 1)')
        self.day = date(2026, 12, 2)
        self.next_day = date(2026, 12, 3)
        self.db.executemany('INSERT INTO daily VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', (
            (str(day), source, tag, host, requests, requests * 1000, 0, s5, errors,
             requests // 2 if source == 'teo' else 0, requests * 1000, requests)
            for day in (self.day, self.next_day)
            for source, tag, host, requests, s5, errors in (
                ('nginx', 'collector', 'example.com', 11, 0, 0),
                ('nginx', 'collector', 'a.example.com', 7, 1, 1),
                ('teo', 'feed', 'b.example.com', 16, 0, 2),
                ('nginx', 'collector', 'example.com.example.net', 50, 0, 0),
            )
        ))
        self.db.execute('CREATE TABLE batch(source, tag, hash, stored_day, path, rows)')
        self.key_attr = curses.A_BOLD
        self.row_attr = curses.A_DIM
        colors = patch('client.tui.setup_colors', return_value=(self.key_attr, (self.row_attr,)))
        colors.start()
        self.addCleanup(colors.stop)
        self.chrome = ChromeColors(*range(1001, 1013))
        chrome = patch('client.tui.setup_chrome', return_value=self.chrome)
        chrome.start()
        self.addCleanup(chrome.stop)

    def test_nested_enter_and_back_keep_exact_scope_across_date_and_source_changes(self):
        win = Screen([curses.KEY_DOWN, 10, curses.KEY_DOWN, 10, ord('d'), 9, 27, 10, ord('q')])
        with patch('client.tui.raw_view') as raw, patch('client.tui.period_dialog',
                                                       return_value=(self.next_day, self.next_day)):
            viewer(win, self.db, None, (self.day, self.day), 'all', '', False)

        raw.assert_called_once()
        self.assertEqual(raw.call_args.args, (win, self.db, None, (self.day, self.day),
                                             ('nginx', 'collector', 'a.example.com'), False, None))
        self.assertEqual(raw.call_args.kwargs['breadcrumb'], ('example.com',))
        self.assertIsNone(raw.call_args.kwargs['filtered'])
        self.assertEqual(sites(win.frames[0]), ['example.net', 'example.com', 'example.com'])
        for frame in win.frames[2:6]:
            self.assertEqual(sites(frame), ['b.example.com', 'example.com', 'a.example.com'])
        for frame in (win.frames[6], win.frames[8]):
            self.assertEqual(sites(frame), ['example.com', 'a.example.com'])
        restored = [text.split()[0] for y, _, text, attr in win.frames[7]
                    if 3 <= y < 10 and attr == self.chrome.highlight]
        self.assertEqual(restored, ['example.com'])

    def test_adaptive_table_and_explicit_footer_attributes(self):
        for width in (50, 80, 120):
            with self.subTest(width=width):
                win = Screen([ord('r'), ord('q')], width)
                viewer(win, self.db, None, (self.day, self.day), 'nginx', '', False)
                header, row = (line_at(win.frames[0], line, width) for line in (2, 3))
                self.assertEqual(header.split(), ['Site', 'Traffic▽', 'Requests', 'Hit%', 'ERR'])
                for heading, cell in (('Traffic', 'KB'), ('Requests', '50'), ('Hit%', '—'), ('ERR', '0')):
                    self.assertEqual(header.index(heading) + len(heading) + (heading == 'Traffic'),
                                     row.rindex(cell) + len(cell))
                self.assertTrue(header.startswith(' ') and row.startswith(' '))
                self.assertTrue(any(y == 2 and x == 0 and len(text) == width and attr == self.chrome.active
                                    for y, x, text, attr in win.frames[0]))
                self.assertIn(('Traffic▽', self.chrome.inactive),
                              [(text, attr) for y, _, text, attr in win.frames[0] if y == 2])
                spans = [(text, attr) for y, _, text, attr in win.frames[0] if y == 11]
                for letter, rest in (('F', 'ilter'), ('Q', 'uit'), ('E', 'rrors')):
                    self.assertIn((letter, self.key_attr), spans)
                    self.assertIn((rest, curses.A_NORMAL), spans)
                self.assertIn(('Enter', self.key_attr), spans)
                for text, attr in spans:
                    if text.startswith(' '):
                        self.assertEqual(attr, curses.A_NORMAL)
                for frame in win.frames:
                    self.assertTrue(any(y == 3 and x == 0 and len(text) == width and attr == self.chrome.highlight
                                        for y, x, text, attr in frame))

    def test_log_shows_cache_hit_rate_at_root_and_host_levels(self):
        for source in ('teo', 'merged'):
            with self.subTest(source=source):
                win = Screen([10, ord('q')], width=50)
                viewer(win, self.db, Path('.'), (self.day, self.day), source, 'b.example.com', False)
                self.assertIn('50.0%', line_at(win.frames[0], 3, win.width))
                self.assertIn('b.example.com', line_at(win.frames[1], 3, win.width))
                self.assertIn('50.0%', line_at(win.frames[1], 3, win.width))

    def test_site_sort_changes_order_and_keeps_the_selected_site(self):
        win = Screen([ord('s'), ord('j'), ord('j'), ord('j'), 10, 10, ord('q')])
        viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
        self.assertEqual(sites(win.frames[0]), ['example.net', 'example.com', 'example.com'])
        self.assertEqual(sites(win.frames[-1]), ['example.com', 'example.com', 'example.net'])
        self.assertTrue(any(y == 2 and text == 'ERR▽' and attr == self.chrome.inactive
                            for y, _, text, attr in win.frames[-1]))
        self.assertTrue(any(y == 5 and 'example.net' in text and attr == self.chrome.highlight
                            for y, _, text, attr in win.frames[-1]))

    def test_sort_sidebar_dims_background_and_ignores_outside_input(self):
        for width in (50, 90):
            with self.subTest(width=width):
                win = Screen([ord('s'), curses.KEY_MOUSE, curses.KEY_RIGHT, curses.KEY_MOUSE,
                              curses.KEY_MOUSE, 27, 27, ord('q')], width=width)
                clicks = [(0, width - 3, 1, 0, curses.BUTTON1_CLICKED),
                          (0, 3, 4, 0, curses.BUTTON1_CLICKED),
                          (0, width - 3, 3, 0, curses.BUTTON1_CLICKED)]
                with patch('client.tui.curses.getmouse', side_effect=clicks):
                    viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
                original, first, after_click, after_key, direction, after_direction_click, back, restored = win.frames
                for frame, heading in ((first, 'Sort by'), (after_click, 'Sort by'), (after_key, 'Sort by'),
                                       (direction, 'Sort: Requests'), (after_direction_click, 'Sort: Requests'),
                                       (back, 'Sort by')):
                    self.assertIn(heading, line_at(frame, 2, width)[:24])
                    self.assertEqual(line_at(frame, 3, width)[24:], line_at(original, 3, width)[24:])
                    attrs = [attr for y, x, text, attr in frame if y == 3 and x <= 24 < x + len(text)]
                    self.assertEqual(attrs[-1], self.chrome.muted_selection)
                self.assertEqual(restored, original)

    def test_header_clicks_switch_field_reverse_direction_and_keep_selection(self):
        for width in (50, 90):
            with self.subTest(width=width):
                win = Screen([curses.KEY_MOUSE] * 4 + [ord('q')], width)
                clicks = [(0, width - 1, 2, 0, curses.BUTTON1_CLICKED)] * 2
                clicks += [(0, 2, 2, 0, curses.BUTTON1_CLICKED)] * 2
                with patch('client.tui.curses.getmouse', side_effect=clicks) as events:
                    viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
                self.assertEqual(events.call_count, 4)
                self.assertEqual(sites(win.frames[1]), ['example.com', 'example.com', 'example.net'])
                self.assertEqual(sites(win.frames[2]), ['example.net', 'example.com', 'example.com'])
                for frame, label in zip(win.frames[1:], ('ERR▽', 'ERR△', 'Site△', 'Site▽'), strict=True):
                    self.assertIn(label, line_at(frame, 2, width))
                self.assertTrue(any(y == 5 and 'example.net' in text and attr == self.chrome.highlight
                                    for y, _, text, attr in win.frames[3]))

    def test_clickable_footer_selects_and_opens_a_row_and_jumps_to_ends(self):
        for i in range(12):
            self.db.execute('INSERT INTO daily VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                            (str(self.day), 'nginx', 'collector', f'site{i}.test', 1000 + i,
                             (1000 + i) * 1000, 0, 0, 0, 0, (1000 + i) * 1000, 1000 + i))
        win = Screen([curses.KEY_MOUSE] * 4 + [ord('q')], width=50)

        def click():
            frame = win.frames[-1]
            index = len(win.frames) - 1
            if index == 2:
                return (0, 3, 4, 0, curses.BUTTON1_CLICKED)
            label = ('B', 'T', '', 'Enter')[index]
            x = next(x for y, x, text, attr in frame if y == 11 and text == label and attr == self.key_attr)
            return (0, x, 11, 0, curses.BUTTON1_CLICKED)

        with patch('client.tui.curses.getmouse', side_effect=click):
            viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
        self.assertRegex(line_at(win.frames[0], 11, win.width), r'\bTop +Bottom\b')
        self.assertIn('15/15', line_at(win.frames[1], 10, win.width))
        self.assertIn('1/15', line_at(win.frames[2], 10, win.width))
        self.assertIn('2/15', line_at(win.frames[3], 10, win.width))
        self.assertIn('> site10.test', line_at(win.frames[4], 0, win.width))

    def test_dashboard_has_filled_chart_and_clickable_rank_and_menu_keys(self):
        win = Screen([curses.KEY_RIGHT, curses.KEY_MOUSE, curses.KEY_DOWN, curses.KEY_MOUSE,
                      curses.KEY_MOUSE, curses.KEY_MOUSE, ord('q')], width=90, height=24)

        def click():
            frame = win.frames[-1]
            index = len(win.frames) - 1
            if index in (1, 4):
                return (0, 1, 13, 0, curses.BUTTON1_CLICKED)
            label = 'Enter' if index == 3 else 'Esc'
            x = next(x for y, x, text, attr in frame if y == 23 and text == label and attr == self.key_attr)
            return (0, x, 23, 0, curses.BUTTON1_CLICKED)

        with patch('client.tui.curses.getmouse', side_effect=click):
            viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
        dashboard = win.frames[1]
        self.assertTrue(any(y in range(4, 11) and x > 45 and '█' in text and attr == self.chrome.date
                            for y, x, text, attr in dashboard))
        footer = line_at(dashboard, 23, win.width)
        for text in ('Top', 'Date', 'scroll', '↑↓'):
            self.assertNotIn(text, footer)
        self.assertIn('Top rankings', line_at(win.frames[2], 2, win.width))
        self.assertIn('Top requests', line_at(win.frames[4], 13, win.width))
        self.assertEqual(win.frames[4], win.frames[-1])

    @unittest.skipUnless(hasattr(curses, 'BUTTON5_PRESSED'), 'curses mouse wheel support required')
    def test_mouse_wheel_pages_log_requests_and_keeps_sort_header_clickable(self):
        for i in range(20):
            self.db.execute('INSERT INTO daily VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                            (str(self.day), 'nginx', 'collector', f'site{i}.test', 1000 + i,
                             (1000 + i) * 1000, 0, 0, 0, 0, (1000 + i) * 1000, 1000 + i))
        down, up = curses.BUTTON5_PRESSED, curses.BUTTON4_PRESSED
        wheel = [(0, 20, 5, 0, down), (0, 20, 5, 0, up)]
        win = Screen([curses.KEY_MOUSE, curses.KEY_MOUSE, ord('q')])
        with patch('client.tui.curses.getmouse', side_effect=wheel):
            viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
        self.assertIn('8/23', line_at(win.frames[1], 10, win.width))
        self.assertIn('1/23', line_at(win.frames[2], 10, win.width))
        data = json.dumps([dict(RequestHost='example.net', RequestTime=self.day.isoformat() + 'T12:00:00+08:00',
                               RequestUrl=f'/request-{i}', EdgeResponseStatusCode=200, EdgeResponseBytes=100,
                               RequestBytes=i)
                           for i in range(30)]).encode()
        win = Screen([curses.KEY_MOUSE] * 5 + [ord('q')])
        clicks = [(0, 20, 2, 0, down), *wheel, (0, 29, 2, 0, curses.BUTTON1_CLICKED),
                  (0, 33, 2, 0, curses.BUTTON1_CLICKED)]
        with patch('client.tui.archive_paths', return_value=['fixture.gz']), \
                patch('client.tui.open_archive', return_value=io.BytesIO(data)), \
                patch('client.tui.curses.getmouse', side_effect=clicks):
            raw_view(win, None, Path('.'), (self.day, self.day), ('teo', 'feed', 'example.net'), False)
        self.assertIn('1/30 requests', line_at(win.frames[1], 10, win.width))
        self.assertIn('8/30 requests', line_at(win.frames[2], 10, win.width))
        self.assertIn('1/30 requests', line_at(win.frames[3], 10, win.width))
        self.assertIn('Size▽', line_at(win.frames[4], 2, win.width))
        self.assertIn('30/30 requests', line_at(win.frames[4], 10, win.width))
        self.assertIn('Size△', line_at(win.frames[5], 2, win.width))
        self.assertIn('1/30 requests', line_at(win.frames[5], 10, win.width))

    @unittest.skipUnless(hasattr(curses, 'BUTTON5_PRESSED'), 'curses mouse wheel support required')
    def test_sidebar_wheel_stays_inside_modal_menu(self):
        down, up = curses.BUTTON5_PRESSED, curses.BUTTON4_PRESSED
        win = Screen([ord('s')] + [curses.KEY_MOUSE] * 3 + [27, ord('q')])
        clicks = [(0, 70, 6, 0, down), (0, 5, 5, 0, down), (0, 5, 5, 0, up)]
        with patch('client.tui.curses.getmouse', side_effect=clicks):
            viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
        for frame, label in ((win.frames[2], 'Traffic'), (win.frames[3], 'Site'), (win.frames[4], 'Traffic')):
            chosen = [text.strip(' │') for _, _, text, attr in frame if attr == self.chrome.highlight]
            self.assertIn(label, chosen)

    @unittest.skipUnless(hasattr(curses, 'BUTTON5_PRESSED'), 'curses mouse wheel support required')
    def test_detail_mouse_wheel_pages_parsed_and_raw(self):
        document = {'Source': 'teo', 'Fields': {'RequestID': 'id-' + 'x' * 1400}}
        down, up = curses.BUTTON5_PRESSED, curses.BUTTON4_PRESSED
        win = Screen([10, curses.KEY_MOUSE, curses.KEY_MOUSE, curses.KEY_RIGHT, curses.KEY_MOUSE, ord('q')])
        with patch('client.tui.load_request', return_value=document), \
                patch('client.tui.curses.getmouse', side_effect=[(0, 20, 5, 0, down),
                        (0, 20, 5, 0, up), (0, 20, 5, 0, down)]) as events:
            request_view(win, None, ('teo', 'feed', 'fixture.gz', 0), chrome=self.chrome)
        self.assertNotEqual(line_at(win.frames[1], 10, win.width), line_at(win.frames[2], 10, win.width))
        self.assertIn('1–', line_at(win.frames[3], 10, win.width))
        self.assertIn('7–', line_at(win.frames[-1], 10, win.width))
        self.assertEqual(events.call_count, 3)

    def test_errors_mode_uses_union_count_and_keeps_5xx_filter(self):
        win = Screen([ord('e'), 10, 10, ord('5'), 10, ord('q')])
        with patch('client.tui.raw_view') as raw:
            viewer(win, self.db, None, (self.day, self.day), 'all', '', False)
        self.assertEqual(sites(win.frames[2]), ['b.example.com', 'a.example.com'])
        self.assertEqual(sites(win.frames[4]), ['a.example.com'])
        union, server = raw.call_args_list
        self.assertEqual(union.args[4:6], (('nginx', 'collector', 'a.example.com'), False))
        self.assertTrue(union.kwargs['error_only'])
        self.assertEqual(server.args[4:6], (('nginx', 'collector', 'a.example.com'), True))
        self.assertFalse(server.kwargs['error_only'])

    def test_date_spans_and_dashboard_round_trip(self):
        for start, end, expected, years in (
                (date(2026, 12, 8), date(2026, 12, 12), 'Dec 8 - 12 2026 (d)', ['2026']),
                (date(2026, 11, 30), date(2026, 12, 2), 'Nov 30 - Dec 2 2026 (d)', ['2026']),
                (date(2025, 12, 30), date(2026, 1, 2), 'Dec 30 2025 - Jan 2 2026 (d)', ['2025', '2026']),
                (self.day, self.day, 'Dec 2 2026 (d)', ['2026'])):
            with self.subTest(expected=expected):
                win = Screen([curses.KEY_RIGHT, curses.KEY_LEFT, ord('q')], height=24)
                viewer(win, self.db, Path('.'), (start, end), 'all', '', False)
                log, dashboard, restored = win.frames
                self.assertEqual(line_at(log, 0, win.width).rstrip(), ' LogNeko')
                self.assertEqual((log[1][1], log[1][2], log[1][3]), (0, '  ', curses.A_NORMAL))
                day_spans = [(text, attr) for y, x, text, attr in log if y == 1 and x >= 21]
                self.assertEqual(''.join(text for text, _ in day_spans), expected)
                self.assertEqual([text.strip() for text, attr in day_spans if attr == self.chrome.year], years)
                self.assertIn(('d', self.key_attr), day_spans)
                self.assertIn((' Log ', self.chrome.active), [(t, a) for y, _, t, a in log if y == 1])
                self.assertIn((' Dashboard ', self.chrome.active), [(t, a) for y, _, t, a in dashboard if y == 1])
                self.assertIn('All source observations', line_at(dashboard, 2, win.width))
                self.assertIn(expected, line_at(dashboard, 1, win.width))
                content = '\n'.join(line_at(dashboard, y, win.width) for y in range(3, 22))
                for pane in ('Summary', 'Traffic over time', 'Top hosts', 'Recent arrivals'):
                    self.assertIn(pane, content)
                if start <= self.day <= end:
                    self.assertIn('50.0%', content)
                    self.assertIn('b.example.com', content)
                self.assertEqual(restored, log)
                self.assertFalse(any(t == 'd' for y, _, t, _ in log if y == 11))
                status = line_at(log, 22, win.width)
                self.assertIn('records parsed from 0 files (0 merged)', status)
                self.assertNotIn('read failures', status)

    def test_bidirectional_traffic_coverage_notice_is_hidden_on_log_home(self):
        self.db.execute('UPDATE daily SET total_bytes=56000, request_bytes_known=requests-1 '
                        'WHERE day=? AND host=?', (str(self.day), 'b.example.com'))
        win = Screen([curses.KEY_RIGHT, curses.KEY_LEFT, 10, ord('q')], height=24)
        viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
        log, dashboard, _, scoped = win.frames
        self.assertIn('56.0 KB', line_at(log, 3, win.width))
        self.assertNotIn('Traffic lower bound', line_at(log, 22, win.width))
        self.assertIn('124.0 KB', line_at(dashboard, 4, win.width))
        self.assertIn('Traffic over time', line_at(dashboard, 3, win.width))
        self.assertIn('Traffic lower bound', line_at(dashboard, 22, win.width))
        self.assertIn('Traffic lower bound', line_at(scoped, 22, win.width))
        self.assertRegex(line_at(dashboard, 14, win.width), r'b\.example\.com\s+56\.0 KB')
        self.assertRegex(line_at(dashboard, 15, win.width), r'example\.com\.example\.net\s+50\.0 KB')

    def test_period_menu_grays_tabs_and_preserves_selection_on_cancel(self):
        win = Screen([ord('d'), 27, ord('q')], height=24)
        viewer(win, self.db, None, (self.day, self.day), 'all', '', False)
        menu = [(t, a) for y, _, t, a in win.frames[1] if y == 1 and t in (' Log ', ' Dashboard ')]
        self.assertEqual(menu, [(' Log ', self.chrome.disabled), (' Dashboard ', self.chrome.disabled)])
        self.assertIn('Default period, last 7 days', line_at(win.frames[1], 3, win.width))
        self.assertEqual(win.frames[0], win.frames[-1])

    def test_dashboard_date_click_and_preset_update_log_and_dashboard(self):
        win = Screen([curses.KEY_RIGHT, curses.KEY_MOUSE, curses.KEY_MOUSE,
                      curses.KEY_LEFT, ord('q')], height=24)
        clicks = [(0, 22, 1, 0, curses.BUTTON1_CLICKED), (0, 4, 9, 0, curses.BUTTON1_CLICKED)]
        with patch('client.tui.curses.getmouse', side_effect=clicks):
            viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
        self.assertIn('All Available Data', line_at(win.frames[2], 9, win.width))
        for frame in win.frames[-2:]:
            self.assertIn('Dec 2 - 3 2026 (d)', line_at(frame, 1, win.width))
        self.assertIn('168', line_at(win.frames[-2], 5, win.width))

    def test_request_tabs_keep_parent_disabled_and_folds_across_switches(self):
        win = Screen([10, curses.KEY_MOUSE, curses.KEY_RIGHT, curses.KEY_LEFT, 10, 27])
        document = {'Fields': {'RequestID': 'sample', 'RequestMethod': 'POST'}}
        with patch('client.tui.load_request', return_value=document), patch('client.tui.curses.getmouse',
                return_value=(0, 8, 1, 0, curses.BUTTON1_CLICKED)):
            request_view(win, None, ('teo', 'feed', 'sample', 0), chrome=self.chrome)

        def body(frame):
            return '\n'.join(line_at(frame, y, win.width).strip() for y in range(4, 10))

        self.assertIn('▸ General', body(win.frames[0]))
        for index in (1, 2, 4):
            self.assertRegex(body(win.frames[index]), r'Request ID\s+sample')
        self.assertIn('"RequestID": "sample"', body(win.frames[3]))
        self.assertNotIn('Request ID', body(win.frames[5]))
        for frame in win.frames:
            self.assertEqual([(t, a) for y, _, t, a in frame if y == 1 and t.strip()],
                             [(' Log ', self.chrome.disabled), (' Dashboard ', self.chrome.disabled)])
            self.assertEqual(line_at(frame, 3, win.width).split(), ['KEY', 'VALUE'])
            self.assertTrue(any(y == 3 and x == 0 and len(text) == win.width and attr == self.chrome.active
                                for y, x, text, attr in frame))
            self.assertFalse(any(attr == self.chrome.active and not text.strip()
                                 for y, _, text, attr in frame if y == 2))
        parsed = win.frames[1]
        value_span = next((x, text) for y, x, text, _ in parsed if text == 'sample')
        self.assertEqual(line_at(parsed, 3, win.width).index('VALUE'), value_span[0])

    def test_copy_uses_the_complete_selected_formatted_value(self):
        value = 'request-值-' * 30
        document = {'Fields': {'RequestID': value}}
        win = Screen([10, curses.KEY_DOWN, curses.KEY_DOWN, ord('C'), ord('q')], width=50)
        with patch('client.tui.load_request', return_value=document), patch('client.tui.sys.stdout',
                new_callable=io.StringIO) as output:
            request_view(win, None, ('teo', 'feed', 'one', 0), chrome=self.chrome)
        command = output.getvalue()
        self.assertTrue(command.startswith('\x1b]52;c;') and command.endswith('\x1b\\'))
        self.assertEqual(base64.b64decode(command[7:-2]).decode(), value)
        self.assertFalse(any(text == 'C' for _, _, text, _ in win.frames[1]))
        selected = win.frames[3]
        self.assertIn((5, 45, 'C', self.chrome.selected_copy), selected)
        self.assertTrue(any(y == 5 and attr == self.chrome.selected_key for y, _, _, attr in selected))
        self.assertTrue(any(y == 5 and attr == self.chrome.selected_value for y, _, _, attr in selected))
        self.assertFalse(any(y > 5 and attr in (self.chrome.highlight, self.chrome.selected_key,
                                              self.chrome.selected_copy, self.chrome.selected_value)
                             for y, _, _, attr in selected))
        self.assertEqual([y for y, _, text, _ in selected if text == 'C'], [5])
        self.assertTrue(any('Copy sent to terminal' in text for _, _, text, _ in win.frames[4]))

    def test_status_and_cache_values_in_parsed_use_semantic_colors(self):
        win = Screen([10, ord('q')])
        document = {'Fields': {'EdgeCacheStatus': 'miss', 'EdgeResponseStatusCode': 502}}
        with patch('client.tui.load_request', return_value=document):
            request_view(win, None, ('teo', 'mainland', 'edge.gz', 0), chrome=self.chrome,
                         key_attr=self.key_attr)
        value_spans = {(t, a) for y, _, t, a in win.frames[1] if 5 <= y <= 6}
        self.assertIn(('miss', self.key_attr), value_spans)
        self.assertIn(('502 Bad Gateway', self.key_attr), value_spans)
        self.assertEqual(field_tone('Status', '200 OK, 502 Bad Gateway'), 'bad')
        self.assertEqual(field_tone('Cache', 'HIT, MISS'), 'bad')
        self.assertIsNone(field_tone('Request ID', '502'))

    def test_http_status_colors_include_information_redirects_and_timeouts(self):
        day = datetime(2026, 12, 2, 18, 3)
        codes = ((101, self.chrome.neutral), (204, self.chrome.date), (302, self.chrome.neutral),
                 (404, self.chrome.warning), (700, self.chrome.warning), (408, self.key_attr),
                 (0, self.key_attr), (503, self.key_attr))
        for code, attr in codes:
            with self.subTest(code=code):
                win = Screen([])
                draw_request_row(win, 3, (day, code, '-', None, None, 'GET', '/'),
                                 request_layout(win.width), False, self.chrome, self.key_attr)
                self.assertIn((str(code), attr), [(text, style) for _, _, text, style in win.spans])
        win = Screen([])
        draw_request_row(win, 3, (day, 200, '-', None, None, 'GET', '/', True),
                         request_layout(win.width), False, self.chrome, self.key_attr)
        self.assertIn(('200', self.key_attr), [(text, style) for _, _, text, style in win.spans])
        self.assertEqual(field_tone('Status (teo/feed)', '200 OK', True), 'bad')
        self.assertEqual(field_tone('Status', '0'), 'bad')

    def test_dashboard_renders_host_capacity_and_right_aligned_masked_source(self):
        from client.dashboard import DashboardStats, RecentRequest
        from client.dashboard_ui import Dashboard

        panel = Dashboard(None, None)
        panel.dates = (self.day, self.day)
        panel.stats = DashboardStats(300, 8, 3, 4, 1, ((self.day, 300),),
                                     tuple((f'host{i}.example.net', 100 - i, False) for i in range(1, 9)),
                                     request_bytes_known=8)
        panel.recent = [RecentRequest(datetime(2026, 12, 2, 18, 3), 'example.net', 404,
                                     'GET', '/asset', '2402:1234::', 'nginx', 'collector')]
        for height, visible in ((18, 5), (24, 8)):
            with self.subTest(height=height):
                win = Screen([], width=100, height=height)
                panel.draw(win, self.chrome, self.key_attr)
                heading = {text.strip(): attr for _, _, text, attr in win.spans if text.strip() in
                           ('Summary', 'Traffic over time', 'Top hosts', 'Recent arrivals')}
                self.assertEqual(heading, {'Summary': curses.A_NORMAL, 'Traffic over time': curses.A_NORMAL,
                                           'Top hosts': self.chrome.active, 'Recent arrivals': self.chrome.active})
                rank_header = 4 + (height - 5) // 2
                self.assertIn((rank_header, 1, 'T', self.key_attr), win.spans)
                self.assertEqual(sum('host' in text and '.example.net' in text for _, _, text, _ in win.spans), visible)
                y, x, suffix, _ = next(span for span in win.spans if '2402:1234:: -> nginx/collector' == span[2])
                self.assertEqual(x + len(suffix), 100)
                self.assertIn((y, 61, '404', self.chrome.warning), win.spans)
                self.assertIn('https://example.net/asset', line_at(win.spans, y + 1, win.width))

    def test_request_display_fits_size_and_duration_at_normal_terminal_widths(self):
        day = datetime(2026, 12, 2, 18, 3)
        for width in (50, 80, 120):
            with self.subTest(width=width):
                win = Screen([], width=width)
                layout = request_layout(width)
                header = request_line(('At', 'Code', 'Cache', 'Size', 'Time', 'Method', 'PATH'), layout)
                self.assertEqual(header.split(), ['At', 'Code', 'Cache', 'Size', 'Time', 'Method', 'PATH'])
                self.assertEqual(layout[0][1], 4)
                draw_request_row(win, 6, (day, 1234, '-', None, None, 'GET', '/wide'), layout, True,
                                 self.chrome, self.key_attr)
                self.assertRegex(line_at(win.spans, 6, width), r'^ \S+(?: \S+)?\s1234\s')
                self.assertTrue(any(y == 6 and x == 0 and len(text) == width and a == self.chrome.highlight
                                    for y, x, text, a in win.spans))
                draw_request_row(win, 3, (day, 200, 'hit', 2000, 124, 'GET', '/path'), layout, True,
                                 self.chrome, self.key_attr)
                draw_request_row(win, 4, (day, 502, 'miss', None, None, 'GET', '/fail'), layout, False,
                                 self.chrome, self.key_attr)
                draw_request_row(win, 5, (day, 304, 'stale', 0, 0, 'GET', '/cache'), layout, False,
                                 self.chrome, self.key_attr)
                self.assertRegex(line_at(win.spans, 3, width), r'200\s+hit\s+2\.0\s?KB?\s+124ms\s+GET\s+/path')
                self.assertRegex(line_at(win.spans, 4, width), r'502\s+miss\s+-\s+-\s+GET\s+/fail')
                self.assertEqual([(t, a) for y, _, t, a in win.spans if y == 3][-3:],
                                 [('200', self.chrome.selected_key), ('hit', self.chrome.selected_key),
                                  ('124ms', self.chrome.highlight)])
                self.assertEqual([(t, a) for y, _, t, a in win.spans if y == 4][-3:-1],
                                 [('502', self.key_attr), ('miss', self.key_attr)])
                self.assertEqual([(t, a) for y, _, t, a in win.spans if y == 5][-3:-1],
                                 [('304', self.chrome.neutral), ('stale', self.chrome.warning)])

    def test_duration_boundary_colors_in_list_and_parsed(self):
        cases = [(0, 'neutral'), (99.999, 'good'), (100, 'neutral'), (299.99, 'neutral'),
                 (300, 'warning'), (999.99, 'warning'), (1000, 'bad'), (90000, 'bad')]
        palette = {'good': self.chrome.date, 'neutral': self.chrome.neutral,
                   'warning': self.chrome.warning, 'bad': self.key_attr}
        for elapsed, tone in cases:
            with self.subTest(elapsed=elapsed):
                self.assertEqual(duration_tone(elapsed), tone)
                self.assertEqual(field_tone('Duration', f'{elapsed} ms'), tone)
                win = Screen([])
                draw_request_row(win, 3, (datetime(2026, 12, 2), 200, 'hit', 4, elapsed, 'GET', '/'),
                                 request_layout(win.width), False, self.chrome, self.key_attr)
                self.assertEqual(win.spans[-1][3], palette[tone])
        self.assertIsNone(duration_tone(None))
        self.assertIsNone(field_tone('Duration', '-1 ms'))

    def test_related_detail_keeps_source_attribution_and_opens_original_raw_fields(self):
        edge = ('teo', 'mainland', 'edge.gz', 0)
        origin = ('nginx', 'edge', 'origin.gz', 1)
        documents = [{'Source': edge[0], 'Node/feed': edge[1], 'Fields': {'RequestID': 'sample'}},
                     {'Source': origin[0], 'Node/feed': origin[1], 'Fields': {'request_id': 'origin-id'}}]
        win = Screen([curses.KEY_RIGHT, curses.KEY_END, ord('q')])
        with patch('client.tui.load_request', side_effect=documents) as loader:
            request_view(win, None, edge, breadcrumb=('example.com', 'www.example.com'), chrome=self.chrome,
                         resolve=lambda _ref, _fields: ([(origin, 'EO request ID')], ''))
        self.assertEqual([call.args[1] for call in loader.call_args_list], [edge, origin])
        first = win.frames[0]
        self.assertEqual(line_at(first, 0, win.width).rstrip(), ' LogNeko > example.com > www.example.com > sample')
        self.assertIn('teo/mainland · General', line_at(first, 4, win.width))
        self.assertIn('nginx/edge · General', line_at(first, 6, win.width))
        raw = '\n'.join(line_at(win.frames[-1], y, win.width) for y in range(4, 10))
        self.assertIn('"request_id": "origin-id"', raw)
        self.assertIn('"Association": "EO request ID"', raw)

    def test_classic_cdn_request_display_uses_its_method_uri_and_cache_status(self):
        line = (b'20261202180300 192.0.2.1 example.com "/item?x=1" 200 0 0 304 - 10 '
                b'"test agent" - GET HTTP/1.1 miss\n')
        row, = (row for row in records(io.BytesIO(line), 'qcloud', 'example.com', False, with_cache=True) if row)
        self.assertEqual(row[1:], (304, 200, 'GET', '/item', 'miss'))

    def test_raw_edge_errors_use_the_original_exception(self):
        base = dict(RequestHost='example.com', RequestTime='2026-12-02T18:03:00+08:00', EdgeResponseBytes=1)
        archive = json.dumps([
            base | dict(RequestUrl=path, EdgeResponseStatusCode=status, EdgeException=exception)
            for path, status, exception in (('/ok', 200, 'no_exception'), ('/timeout', 200, 'origin.timeout'),
                                            ('/unknown', 0, 'no_exception'), ('/client', 404, 'no_exception'),
                                            ('/server', 504, 'origin.timeout'))
        ]).encode()
        paths = lambda five, union: [row[4] for row in records(io.BytesIO(archive), 'teo', 'example.com',
                                                             five, error_only=union) if row]
        self.assertEqual(paths(False, True), ['/timeout', '/unknown', '/server'])
        self.assertEqual(paths(True, False), ['/server'])

    def test_tab_mouse_targets_preserve_transparent_gaps(self):
        for x, current, expected in ((1, 1, 1), (2, 1, 0), (6, 1, 0), (7, 1, 1),
                                     (8, 0, 1), (18, 0, 1), (19, 0, 0)):
            with self.subTest(x=x), patch('client.tui.curses.getmouse',
                    return_value=(0, x, 1, 0, curses.BUTTON1_CLICKED)):
                self.assertEqual(tab_choice(curses.KEY_MOUSE, current), expected)

    def test_request_total_counts_all_browsable_rows_and_active_status_filter(self):
        data = json.dumps([dict(RequestHost='example.net', RequestTime=self.day.isoformat() + 'T12:00:00+08:00',
                                RequestUrl=f'/request-{i}', EdgeResponseStatusCode=(200, 404, 502)[i % 3],
                                EdgeResponseBytes=100, RequestMethod='GET') for i in range(37)]).encode()
        for width in (50, 80, 120):
            for five, errors, expected in ((False, False, 37), (True, False, 12), (False, True, 12)):
                with self.subTest(width=width, five=five, errors=errors), \
                        patch('client.tui.archive_paths', return_value=['fixture.gz']), \
                        patch('client.tui.open_archive', side_effect=lambda *_: io.BytesIO(data)):
                    win = Screen([ord('q')], width)
                    raw_view(win, None, Path('.'), (self.day, self.day), ('teo', 'feed', 'example.net'), five,
                             error_only=errors, chrome=self.chrome)
                    self.assertTrue(line_at(win.frames[0], 10, width).rstrip().endswith(f'1/{expected} requests'))
                    left = line_at(win.frames[0], 10, width).split('1/')[0].strip()
                    self.assertEqual(left, '5xx only' if five else 'errors only' if errors else 'all statuses')

    def test_request_count_finishes_across_background_scan_slices(self):
        data = json.dumps([dict(RequestHost='example.net', RequestTime=self.day.isoformat() + 'T12:00:00+08:00',
                                RequestUrl=f'/request-{i}', EdgeResponseStatusCode=200,
                                EdgeResponseBytes=100) for i in range(37)]).encode()
        win = Screen([-1] * 25 + [ord('q')])
        with patch('client.tui.archive_paths', return_value=['fixture.gz']), \
                patch('client.tui.open_archive', side_effect=lambda *_: io.BytesIO(data)), \
                patch('client.tui.time.monotonic', side_effect=itertools.count(step=.01)):
            raw_view(win, None, Path('.'), (self.day, self.day), ('teo', 'feed', 'example.net'), False)
        self.assertRegex(line_at(win.frames[0], 10, win.width), r'\d+/scanning requests')
        self.assertNotIn('/request-', line_at(win.frames[0], 3, win.width))
        self.assertIn('1/37 requests', line_at(win.frames[-1], 10, win.width))

    def test_empty_request_list_has_zero_total(self):
        win = Screen([ord('q')])
        with patch('client.tui.archive_paths', return_value=[]):
            raw_view(win, None, None, (self.day, self.day), ('teo', 'feed', 'example.net'), False)
        self.assertIn('0/0 requests', line_at(win.frames[0], 10, win.width))

    def test_request_list_sorts_across_archives_and_opens_the_selected_reference(self):
        def batch(*items):
            return json.dumps([dict(RequestHost='example.net', RequestTime=self.day.isoformat() + 'T' + stamp,
                                    RequestUrl=path, EdgeResponseStatusCode=200, EdgeResponseBytes=100,
                                    RequestMethod='GET') for stamp, path in items]).encode()

        early = batch(('12:00:00+08:00', '/same-a'), ('11:00:00+08:00', '/old'))
        late = batch(('05:00:00+00:00', '/newest'), ('04:00:00+00:00', '/same-b'))
        win = Screen([ord('j'), 10, ord('q')])
        with patch('client.tui.archive_paths', return_value=['first.gz', 'last.gz']), \
                patch('client.tui.open_archive', side_effect=[io.BytesIO(early), io.BytesIO(late)]), \
                patch('client.tui.request_view') as detail:
            raw_view(win, None, Path('.'), (self.day, self.day), ('teo', 'feed', 'example.net'), False)
        self.assertEqual([line_at(win.frames[0], y, win.width).split()[-1] for y in range(3, 7)],
                         ['/newest', '/same-a', '/same-b', '/old'])
        self.assertEqual(detail.call_args.args[2], ('teo', 'feed', 'first.gz', 0))

    def test_request_sort_uses_numeric_sizes_and_keeps_no_size_rows_last(self):
        data = json.dumps([dict(RequestHost='example.net', RequestTime=self.day.isoformat() + 'T' + stamp,
                                RequestUrl=path, RequestBytes=size, EdgeResponseStatusCode=200,
                                EdgeResponseBytes=100, RequestMethod='GET')
                           for stamp, path, size in (('12:00:00+08:00', '/missing', None),
                                                     ('11:00:00+08:00', '/small', 12),
                                                     ('10:00:00+08:00', '/large', 1100))]).encode()
        win = Screen([ord('j'), ord('s'), ord('j'), ord('j'), ord('j'), 10, 10, 10,
                      ord('s'), 10, ord('j'), 10, ord('q')])
        with patch('client.tui.archive_paths', return_value=['sorted.gz']), \
                patch('client.tui.open_archive', return_value=io.BytesIO(data)) as archive, \
                patch('client.tui.request_view') as detail:
            raw_view(win, None, Path('.'), (self.day, self.day), ('teo', 'feed', 'example.net'), False)
        archive.assert_called_once()
        self.assertEqual(detail.call_args.args[2], ('teo', 'feed', 'sorted.gz', 1))
        self.assertEqual([line_at(win.frames[7], y, win.width).split()[-1] for y in range(3, 6)],
                         ['/large', '/small', '/missing'])
        self.assertEqual([line_at(win.frames[-1], y, win.width).split()[-1] for y in range(3, 6)],
                         ['/small', '/large', '/missing'])
        first = line_at(win.frames[0], 3, win.width)
        self.assertIn('100 B', first)
        self.assertIn('112 B', line_at(win.frames[-1], 3, win.width))
        self.assertIn('1.2 KB', line_at(win.frames[-1], 4, win.width))

    def test_dashboard_rank_sidebar_selects_modes_and_preserves_background(self):
        keys = [curses.KEY_RIGHT, ord('T'), curses.KEY_RIGHT, curses.KEY_MOUSE, curses.KEY_DOWN, 10,
                ord('t'), curses.KEY_MOUSE, ord('T'), curses.KEY_END, 27, ord('q')]
        win = Screen(keys, width=90, height=24)
        clicks = [(0, 70, 9, 0, curses.BUTTON1_CLICKED), (0, 5, 9, 0, curses.BUTTON1_CLICKED)]
        with patch('client.tui.curses.getmouse', side_effect=clicks):
            viewer(win, self.db, Path('.'), (self.day, self.day), 'all', '', False)
        self.assertIn('Top hosts', line_at(win.frames[1], 13, win.width))
        for frame in win.frames[2:5]:
            self.assertIn('Top rankings', line_at(frame, 2, win.width))
            self.assertEqual(line_at(frame, 3, win.width)[28:], line_at(win.frames[1], 3, win.width)[28:])
        self.assertIn((3, 0, line_at(win.frames[1], 3, win.width), self.chrome.muted), win.frames[2])
        self.assertIn('Top requests', line_at(win.frames[6], 13, win.width))
        self.assertIn('example.net', line_at(win.frames[6], 14, win.width))
        self.assertIn('Top HTTP status', line_at(win.frames[-1], 13, win.width))
        self.assertIn('Known 0/84 · indexed 0', line_at(win.frames[-1], 14, win.width))
        self.assertIn((13, 1, 'T', self.key_attr), win.frames[-1])
        self.assertEqual(win.frames[-4], win.frames[-1])
