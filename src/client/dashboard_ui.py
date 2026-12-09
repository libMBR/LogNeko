"""Four-pane rendering and incremental recent-archive loading for the dashboard."""

import curses
import time

from client.dashboard import ScanProgress, load_dashboard, recent_requests, traffic_series
from client.panel import cell_width, fit_text, format_requests, format_traffic
from client.rankings import RANK_MODES, RankingView
from client.status import status_tone, value_style


def _paint(win, y, x, width, text, attr=curses.A_NORMAL):
    height, screen_width = win.getmaxyx()
    width = min(width, screen_width - x)
    if 0 <= y < height - 1 and width > 0:
        win.addstr(y, x, fit_text(text, width), attr)


def _recent(win, rect, request, chrome, key_attr):
    x, y, width, remaining = rect
    code = str(request.status)
    prefix = f'{request.stamp:%H:%M:%S} '
    left = f'{prefix}{code} {request.method}'
    source = request.source + ('/' + request.source_tag if request.source_tag else '')
    right = f'{request.client_ip} -> {source or "-"}'
    if cell_width(right) > width:
        right = f'{request.client_ip} → {source or "-"}'
    if cell_width(right) > width:
        right = f'{request.client_ip} → {request.source or "-"}'
    separate = cell_width(left) + cell_width(right) + 1 > width
    rows = 3 if separate else 2
    if rows > remaining:
        return 0
    _paint(win, y, x, width, left)
    right = fit_text(right, width).rstrip()
    _paint(win, y + separate, x + width - cell_width(right), cell_width(right), right)
    attr = value_style(status_tone(request.status, request.timed_out), False, chrome, key_attr, curses.A_NORMAL)
    if len(prefix) + len(code) <= width:
        _paint(win, y, x + len(prefix), len(code), code, attr)
    _paint(win, y + rows - 1, x, width, request.url)
    return rows


def _chart(win, rect, stats, dates, chrome):
    x, y, width, height = rect
    if width < 12 or height < 3:
        if height > 0:
            _paint(win, y, x, width, 'Resize to view chart', chrome.year)
        return
    label_width = min(9, max(7, width // 4))
    columns, rows = width - label_width - 1, height - 2
    values = traffic_series(dates, stats.daily_bytes, columns)
    maximum = max(values, default=0)
    axis_x = x + label_width
    for line in range(rows):
        _paint(win, y + line, axis_x, 1, '│', chrome.year)
    _paint(win, y, x, label_width - 1, format_traffic(maximum).replace(' ', ''), chrome.year)
    if rows > 1:
        _paint(win, y + rows - 1, x, label_width - 1, '0', chrome.year)
    blocks = ' ▁▂▃▄▅▆▇█'
    count = len(values)
    for index, value in enumerate(values):
        if not value:
            continue
        start, end = index * columns // count, (index + 1) * columns // count
        bar_width = max(1, end - start - 1)
        fill = max(1, (value * rows * 8 + maximum // 2) // maximum)
        for level in range((fill + 7) // 8):
            block = blocks[min(8, fill - level * 8)]
            _paint(win, y + rows - 1 - level, axis_x + 1 + start, bar_width,
                   block * bar_width, chrome.date)
    _paint(win, y + rows, axis_x, width - label_width, '└' + '─' * columns, chrome.year)
    first, last = (day.strftime('%y-%m-%d') for day in dates)
    _paint(win, y + rows + 1, x, width, first, chrome.year)
    if width >= len(first) + len(last) + 1:
        _paint(win, y + rows + 1, x + width - len(last), len(last), last, chrome.year)


class Dashboard:
    def __init__(self, db, state):
        self.db, self.state = db, state
        self.stats, self.dates = None, None
        self.recent, self.scan = [], None
        self.progress = ScanProgress()
        self.recent_limit = 6
        self.rank_index = 0
        self.rankings = None

    @property
    def rank_mode(self):
        return RANK_MODES[self.rank_index]

    @property
    def pending(self):
        return self.scan is not None

    def select_rank(self, index):
        self.rank_index = index
        if self.rank_index and self.rankings is None:
            self.rankings = RankingView(self.db, self.dates)

    def refresh(self, dates):
        stats = load_dashboard(self.db, dates)
        self.close()
        self.stats = stats
        self.dates, self.recent = dates, []
        self.progress = ScanProgress()
        self.scan = recent_requests(self.db, self.state, dates, limit=self.recent_limit, progress=self.progress)
        if self.rank_index:
            self.rankings = RankingView(self.db, dates)

    def advance(self):
        if self.scan is None:
            return
        deadline = time.monotonic() + .02
        while time.monotonic() < deadline:
            try:
                request = next(self.scan)
            except StopIteration:
                self.scan.close()
                self.scan = None
                break
            if request is not None:
                self.recent.append(request)

    def close(self):
        if self.scan is not None:
            self.scan.close()
            self.scan = None
        self.rankings = None

    def draw(self, win, chrome, key_attr=curses.A_NORMAL):
        height, width = win.getmaxyx()
        body_height = max(0, height - 5)
        divider_x, divider_y = width // 2, 3 + body_height // 2
        left_width, right_width = max(0, divider_x - 2), max(0, width - divider_x - 2)
        for y in range(3, height - 2):
            _paint(win, y, divider_x, 1, '│', chrome.year)
        _paint(win, divider_y, 1, width - 1, '─' * max(0, width - 1), chrome.year)
        _paint(win, divider_y, divider_x, 1, '┼', chrome.year)
        mode = self.rank_mode
        coverage = self.rankings.coverage(mode) if mode.raw else None
        rank_heading = 'Top hosts' if not self.rank_index else 'Top ' + mode.title.removeprefix('Hosts by ')
        if coverage is not None and coverage.omitted:
            rank_heading = 'Top approx. ' + mode.title
        panels = ((1, 3, left_width, divider_y - 3, 'Summary'),
                  (divider_x + 2, 3, right_width, divider_y - 3, 'Traffic over time'),
                  (1, divider_y + 1, left_width, height - divider_y - 3, rank_heading),
                  (divider_x + 2, divider_y + 1, right_width, height - divider_y - 3, 'Recent arrivals'))
        for x, y, pane_width, pane_height, name in panels:
            if pane_height > 0:
                attr = chrome.active if y > divider_y else curses.A_NORMAL
                _paint(win, y, x, pane_width, name, attr)
                if x == 1 and y > divider_y:
                    _paint(win, y, x, 1, 'T', key_attr if chrome.active_key is None else chrome.active_key)
        x, y, pane_width, pane_height, _ = panels[0]
        hit_rate = f'{self.stats.cache_hits / self.stats.cache_requests:.1%}' if self.stats.cache_requests else '—'
        metrics = (('Traffic', format_traffic(self.stats.total_bytes)),
                   ('Requests', format_requests(self.stats.requests)),
                   ('Hit rate', hit_rate), ('Errors', format_requests(self.stats.errors)))
        for offset, (label, value) in enumerate(metrics, 1):
            if offset < pane_height:
                _paint(win, y + offset, x, pane_width, f'{label:<9} {value}')
        if pane_height > 5:
            _paint(win, y + pane_height - 1, x, pane_width, 'Hits: Edge/CDN', chrome.year)
        x, y, pane_width, pane_height, _ = panels[1]
        _chart(win, (x, y + 1, pane_width, pane_height - 1), self.stats, self.dates, chrome)
        x, y, pane_width, pane_height, _ = panels[2]
        if coverage is not None and pane_height > 1:
            info = f'Known {coverage.known:,}/{coverage.total:,}'
            if coverage.indexed < coverage.total:
                info += f' · indexed {coverage.indexed:,}'
            if coverage.omitted:
                info += ' · lower estimates'
            _paint(win, y + 1, x, pane_width, info, chrome.year)
            y, pane_height = y + 1, pane_height - 1
            if pane_height > 2:
                _paint(win, y + 1, x, pane_width, mode.basis, chrome.year)
                y, pane_height = y + 1, pane_height - 1
        limit = max(0, pane_height - 1)
        if self.rank_index == 0:
            entries = ((label, format_traffic(value)) for label, value, _ in self.stats.top_hosts[:limit])
        elif mode.raw:
            entries = ((label, format_requests(count)) for label, count in self.rankings.rows(mode, limit=limit))
        else:
            entries = ((label, f'{value:.1f}%' if mode.unit == 'percent' else format_requests(value))
                       for label, value in self.rankings.rows(mode, limit=limit))
        index = 0
        for index, (label, amount) in enumerate(entries, 1):
            rank = str(index)
            label_width = max(0, pane_width - len(amount) - len(rank) - 2)
            row_style = curses.A_NORMAL
            if mode.key == 'status':
                row_style = value_style(status_tone(int(label)), False, chrome, key_attr, row_style)
            _paint(win, y + index, x, pane_width, f'{rank} {fit_text(label, label_width)} {amount}', row_style)
        if index == 0 and pane_height > 1:
            _paint(win, y + 1, x, pane_width, 'No observations')
        x, y, pane_width, pane_height, _ = panels[3]
        used = 1
        for request in self.recent:
            drawn = _recent(win, (x, y + used, pane_width, pane_height - used), request, chrome, key_attr)
            if not drawn:
                break
            used += drawn
        if used == 1 and pane_height > 1:
            _paint(win, y + 1, x, pane_width, 'Loading…' if self.scan is not None else 'No retained requests')
