#!/usr/bin/python3
"""Read-only LogNeko query interface."""
import argparse
import base64
import curses
import json
import math
import re
import sqlite3
import sys
import time
import zlib
from bisect import bisect_right
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from shared.cdn import parse_line
from shared.archive import (CST, MAX_LOG, archive_units, daily_error_column, error_gap_count,
                     edge_archive_objects, nginx_record, request_size, response_error, response_millis)
from client.dashboard_ui import Dashboard
from client.detail import request_sections
from client.filter import FilterError, Group, compile_filter
from client.filter_ui import edit_filter
from client.period import PERIOD_LABELS, choose_period, period
from client.query import FilteredView
from client.merge import MergedView
from client.rankings import RANK_MODES
from client.status import explicit_timeout, status_text_tone, status_tone, value_style
from client.sort import (DEFAULT_REQUEST_ORDER, DEFAULT_SITE_ORDER, REQUEST_SORTS, SITE_SORTS,
                          SortOrder, sort_requests, sort_sites)
from client.panel import (cell_width, daily_traffic_columns, fit_text, format_traffic, site_rows, source_seed,
                           table_layout, table_line)
from shared.config import configure
from shared.storage import open_archive

MAIN_TABS = ('Log', 'Dashboard')
DETAIL_TABS = ('Parsed', 'Raw')
LEFT_MARGIN = 1
TAB_INDENT = '  '
TAB_GAP = ' '
DETAIL_HEADER_ROW = 3
DETAIL_BODY_ROW = DETAIL_HEADER_ROW + 1
ENTER_KEYS = (10, 13, curses.KEY_ENTER)
TAB_KEYS = (curses.KEY_LEFT, curses.KEY_RIGHT)
WHEEL_UP = getattr(curses, 'BUTTON4_PRESSED', 0)
WHEEL_DOWN = getattr(curses, 'BUTTON5_PRESSED', 0)
SITE_COLUMNS = ('site', 'traffic', 'requests', 'hit_rate', 'errors')
SITE_LABELS = ('Site', 'Traffic', 'Requests', 'Hit%', 'ERR')
REQUEST_LABELS = ('At', 'Code', 'Cache', 'Size', 'Time', 'Method', 'PATH')
PERIOD_KEYS = (ord('d'), ord('D'))
MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')


@dataclass(frozen=True, slots=True)
class ChromeColors:
    active: int = curses.A_REVERSE
    inactive: int = curses.A_NORMAL
    disabled: int = curses.A_DIM
    date: int = curses.A_NORMAL
    year: int = curses.A_NORMAL
    selected_key: int = curses.A_REVERSE
    selected_value: int = curses.A_REVERSE
    selected_copy: int = curses.A_REVERSE
    highlight: int = curses.A_REVERSE
    warning: int = curses.A_NORMAL
    selected_warning: int = curses.A_REVERSE
    neutral: int = curses.A_NORMAL
    muted: int = curses.A_DIM
    muted_selection: int = curses.A_DIM | curses.A_REVERSE
    active_key: int | None = None


def summary(db, dates, source, host):
    sql_source = '' if source == 'all' else source
    error_sum = f'SUM({daily_error_column(db)})'
    traffic_column, known_column = daily_traffic_columns(db)
    records = db.execute(f'''SELECT source, tag, host, SUM(requests), SUM({traffic_column}),
                         SUM(s4xx), SUM(s5xx), SUM({known_column}), {error_sum},
                         SUM(CASE WHEN source IN ('teo','qcloud') THEN cache_hits ELSE 0 END),
                         SUM(CASE WHEN source IN ('teo','qcloud') THEN requests ELSE 0 END)
                         FROM daily WHERE day BETWEEN ? AND ?
                         AND (?='' OR source=?) AND instr(host,?)>0 GROUP BY source,tag,host''',
                         (*(d.isoformat() for d in dates), sql_source, sql_source, host.lower()))
    rows, error_totals, cache_counts = [], {}, {}
    for row in records:
        rows.append(row[:-3])
        error_totals[row[:3]] = row[-3]
        cache_counts[row[:3]] = row[-2:]
    return rows, error_totals, cache_counts


def archive_paths(db, dates, source, tag):
    for _, _, _, _, path in archive_units(db, dates, source, tag, include_empty=True):
        yield path


def records(stream, source, host, errors, *, with_index=False, archive_path=None, error_only=False,
            with_cache=False, with_duration=False, with_request_size=False, with_timeout=False):
    if source == 'teo':
        data = stream.read(MAX_LOG + 1)
        if len(data) > MAX_LOG:
            raise ValueError('Archive exceeds the size limit')
        items = edge_archive_objects(data, archive_path)
    else:
        items = stream
    hosts = {host}
    for i, item in enumerate(items):
        if i % 256 == 0:
            yield None  # allow redraw/cancellation even when no record matches
        try:
            if source == 'nginx':
                parsed = nginx_record(item, hosts, with_time=True)
                if parsed is None:
                    continue
                row, stamp = parsed
                status, size = int(row['status']), int(row['bytes_sent'])
                cache = row.get('upstream_cache_status')
                method, path = row['request_method'], row['request_uri']
            elif source == 'teo':
                if not isinstance(item, dict) or str(item.get('RequestHost', '')).lower().rstrip('.') != host:
                    continue
                row = item
                status, size = int(item['EdgeResponseStatusCode']), int(item['EdgeResponseBytes'])
                stamp = datetime.fromisoformat(item['RequestTime'])
                method = item.get('RequestMethod', '-')
                cache = item.get('EdgeCacheStatus')
                path = item.get('RequestUrl') or item.get('RequestUrlPath') or '-'
            else:
                row = parse_line(item, with_request=True)
                if row is None or row[1] != host:
                    continue
                stamp, _, size, status, _, hit, method, path = row
                cache = 'hit' if hit else 'miss'
            if (stamp.utcoffset() is not None and (not errors or status // 100 == 5)
                    and (not error_only or response_error(source, status, item))):
                path = str(path).split('?', 1)[0].split('#', 1)[0]
                result = (stamp.astimezone(CST), status, size, str(method), path if path.startswith('/') else '-')
                if with_cache:
                    result = (*result, (cache.strip().lower() or '-') if isinstance(cache, str) else '-')
                if with_duration:
                    result = (*result, response_millis(source, row))
                if with_request_size:
                    result = (*result, request_size(source, row))
                if with_timeout:
                    result = (*result, explicit_timeout(source, row))
                yield (*result, i) if with_index else result
        except (KeyError, UnicodeError, ValueError, TypeError, OverflowError):
            continue


def put(win, y, text, attr=curses.A_NORMAL, *, limit=None):
    height, width = win.getmaxyx()
    if not 0 <= y < height or width <= LEFT_MARGIN:
        return
    # Only the lower-right screen cell would cause scrolling in curses.
    available = width - LEFT_MARGIN - (y == height - 1)
    if limit is not None:
        available = min(available, limit)
    win.addstr(y, 0, ' ' * LEFT_MARGIN + fit_text(text, available), attr)


def setup_colors():
    """Return the help key attribute and fixed palette for nonmerged rows."""
    try:
        if not curses.has_colors():
            return curses.A_NORMAL, ()
        try:
            curses.use_default_colors()
            background = -1
        except curses.error:
            background = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_RED, background)
        key_attr = curses.color_pair(1)
    except curses.error:
        return curses.A_NORMAL, ()

    colors = (33, 37, 41, 69, 75, 81, 111, 135, 141, 171, 178, 207, 209, 215)
    if curses.COLORS < 256:
        colors = (curses.COLOR_GREEN, curses.COLOR_YELLOW, curses.COLOR_BLUE,
                  curses.COLOR_MAGENTA, curses.COLOR_CYAN)
    palette = []
    for pair, color in enumerate(colors[:max(0, curses.COLOR_PAIRS - 7)], 7):
        try:
            curses.init_pair(pair, color, background)
            palette.append(curses.color_pair(pair))
        except curses.error:
            break
    return key_attr, tuple(palette)


def setup_chrome():
    fallback = ChromeColors()
    try:
        if not curses.has_colors() or curses.COLOR_PAIRS < 7:
            return fallback
        background = 240 if curses.COLORS >= 256 else curses.COLOR_WHITE
        try:
            curses.use_default_colors()
            base = -1
        except curses.error:
            base = curses.COLOR_BLACK
        pairs = ((curses.COLOR_BLACK, curses.COLOR_GREEN), (curses.COLOR_WHITE, curses.COLOR_BLUE),
                 (curses.COLOR_WHITE if curses.COLORS >= 256 else curses.COLOR_BLACK, background),
                 (curses.COLOR_GREEN, base), (75 if curses.COLORS >= 256 else curses.COLOR_CYAN, base))
        for index, (fg, bg) in enumerate(pairs, 2):
            curses.init_pair(index, fg, bg)
        active, inactive, disabled, day, year = (curses.color_pair(index) for index in range(2, 7))
        if curses.COLOR_PAIRS < 25:
            return ChromeColors(active, inactive, disabled, day, year,
                                active, active, active, active)
        selection_bg = 51 if curses.COLORS >= 256 else curses.COLOR_CYAN
        selection_colors = (22, 18, 88, curses.COLOR_BLACK) if curses.COLORS >= 256 else (
            curses.COLOR_BLACK, curses.COLOR_BLACK, curses.COLOR_BLACK, curses.COLOR_BLACK)
        for index, color in enumerate(selection_colors, 21):
            curses.init_pair(index, color, selection_bg)
        selected_key, selected_value, selected_copy, highlight = (curses.color_pair(index) for index in range(21, 25))
        warning, selected_warning = curses.A_NORMAL, highlight
        if curses.COLOR_PAIRS >= 27:
            curses.init_pair(25, curses.COLOR_YELLOW, base)
            curses.init_pair(26, 58 if curses.COLORS >= 256 else curses.COLOR_BLACK, selection_bg)
            warning, selected_warning = curses.color_pair(25), curses.color_pair(26)
        neutral = curses.A_NORMAL
        if curses.COLOR_PAIRS >= 28:
            curses.init_pair(27, curses.COLOR_WHITE, base)
            neutral = curses.color_pair(27)
        muted, muted_selection = fallback.muted, fallback.muted_selection
        if curses.COLORS >= 256 and curses.COLOR_PAIRS >= 30:
            curses.init_pair(28, 244, base)
            curses.init_pair(29, 250, 240)
            muted, muted_selection = curses.color_pair(28), curses.color_pair(29)
        active_key = None
        if curses.COLOR_PAIRS >= 31:
            curses.init_pair(30, 88 if curses.COLORS >= 256 else curses.COLOR_RED, curses.COLOR_GREEN)
            active_key = curses.color_pair(30)
        return ChromeColors(active, inactive, disabled, day, year | curses.A_BOLD,
                            selected_key, selected_value, selected_copy, highlight, warning, selected_warning,
                            neutral, muted, muted_selection, active_key)
    except curses.error:
        return fallback


def spans(win, y, items, *, x=0):
    height, width = win.getmaxyx()
    if not 0 <= y < height:
        return
    for text, attr in items:
        remaining = width - (y == height - 1) - x
        if remaining <= 0:
            break
        size = cell_width(text)
        win.addstr(y, x, text if size <= remaining else fit_text(text, remaining), attr)
        x += min(size, remaining)


def date_spans(dates, chrome, key_attr):
    start, end = dates
    first = f'{MONTHS[start.month - 1]} {start.day}'
    if start == end:
        parts = [(first, chrome.date)]
    elif start.year != end.year:
        parts = [(first, chrome.date), (f' {start.year}', chrome.year),
                 (f' - {MONTHS[end.month - 1]} {end.day}', chrome.date)]
    else:
        last = str(end.day) if start.month == end.month else f'{MONTHS[end.month - 1]} {end.day}'
        parts = [(f'{first} - {last}', chrome.date)]
    return [*parts, (f' {end.year}', chrome.year), (' (', curses.A_NORMAL),
            ('d', key_attr), (')', curses.A_NORMAL)]


def tabs(win, y, names, current, chrome, *, enabled=True, trailing=()):
    items = [(TAB_INDENT, curses.A_NORMAL)]
    for index, name in enumerate(names):
        if index:
            items.append((TAB_GAP, curses.A_NORMAL))
        attr = (chrome.active if index == current else chrome.inactive) if enabled else chrome.disabled
        items.append((f' {name} ', attr))
    if trailing:
        items.append(('  ', curses.A_NORMAL))
        items.extend(trailing)
    spans(win, y, items)


def title(win, *levels):
    put(win, 0, ' > '.join(('LogNeko', *levels)))


def header(win, chrome, text='', *, row=2):
    put(win, row, text, chrome.active)


def header_columns(fields, labels, widths, gap, right_aligned):
    x, columns = LEFT_MARGIN, []
    for index, (field, label, width) in enumerate(zip(fields, labels, widths)):
        if width:
            columns.append((field, label, x, width, index in right_aligned))
            x += width + gap
    return columns


def sorted_header(win, chrome, columns, order):
    header(win, chrome)
    for index, (field, label, x, width, right_aligned) in enumerate(columns):
        attr = chrome.active
        if field == order.field:
            arrow = '▽' if order.descending else '△'
            available = width + (1 if right_aligned and index else 0)
            text = fit_text(label, min(len(label), available - 1)) + arrow
            x += width - cell_width(text) if right_aligned else 0
            attr = chrome.inactive
        else:
            text = fit_text(label, width, 'right' if right_aligned else 'left').rstrip()
        spans(win, 2, [(text, attr)], x=x)


def clicked_order(click, columns, current, choices):
    if click is None or click[1] != 2:
        return None
    x, _ = click
    for index, (field, _, start, width, _) in enumerate(columns):
        left = start - (index != 0)
        right = columns[index + 1][2] - 1 if index + 1 < len(columns) else start + width
        if left <= x < right:
            descending = not current.descending if field == current.field else next(
                default for key, _, default in choices if key == field)
            return SortOrder(field, descending)
    return None


def mouse_input(key, bounds=None):
    if key == curses.KEY_MOUSE:
        try:
            _, x, y, _, buttons = curses.getmouse()
        except curses.error:
            return key, None
        if buttons & (WHEEL_UP | WHEEL_DOWN):
            if bounds is None or bounds[0] <= x < bounds[1] and bounds[2] <= y < bounds[3]:
                return (curses.KEY_PPAGE if buttons & WHEEL_UP else curses.KEY_NPAGE), None
        elif buttons & curses.BUTTON1_CLICKED:
            return key, (x, y)
    return key, None


def mouse_click():
    return mouse_input(curses.KEY_MOUSE)[1]


def clicked_tab(x, names):
    start = len(TAB_INDENT)
    for index, name in enumerate(names):
        end = start + cell_width(name) + 2
        if start <= x < end:
            return index
        start = end + len(TAB_GAP)


def tab_choice(key, current, names=MAIN_TABS, row=1):
    if key == curses.KEY_LEFT:
        return max(0, current - 1)
    if key == curses.KEY_RIGHT:
        return min(len(names) - 1, current + 1)
    if key == curses.KEY_MOUSE:
        click = mouse_click()
        if click is not None and click[1] == row:
            tab = clicked_tab(click[0], names)
            if tab is not None:
                return tab
    return current


def main_navigation(win, key, dates, chrome, key_attr, click):
    if click is None or click[1] != 1:
        return key
    x, _ = click
    tab = clicked_tab(x, MAIN_TABS)
    if tab is not None:
        return TAB_KEYS[tab]
    tail_x = len(TAB_INDENT) + sum(cell_width(name) + 2 for name in MAIN_TABS) + len(TAB_GAP) + 2
    date_width = sum(cell_width(text) for text, _ in date_spans(dates, chrome, key_attr))
    if tail_x <= x < min(tail_x + date_width, win.getmaxyx()[1] - 1):
        return ord('d')
    return key


def parse_status(position, parsed, files, merged, failures, activity=''):
    status = f'{parsed:,} records parsed from {files:,} files'
    if position:
        status = f'{position} | {status}'
    if merged is not None:
        status += f' ({merged:,} merged)'
    if failures:
        status += f' | {failures:,} read failures'
    if activity:
        status += f' | {activity}'
    return status


SHORTCUT_KEYS = {'Enter': 10, 'Esc': 27, 'Space': 32, 'Tab': 9, '↑': curses.KEY_UP, '↓': curses.KEY_DOWN,
                 '←': curses.KEY_LEFT, '→': curses.KEY_RIGHT}


def shortcut_spans(key):
    if key in ('↑↓', '←→'):
        return tuple((char, SHORTCUT_KEYS[char]) for char in key)
    if key != '/' and '/' in key:
        first, second = key.split('/')
        return (*shortcut_spans(first), ('/', None), *shortcut_spans(second))
    return ((key, ord(key.lower()) if len(key) == 1 else SHORTCUT_KEYS[key]),)


def shortcut_input(key, click, hits, row):
    if click is not None and click[1] == row:
        x = click[0]
        return next((action for start, end, action in hits if start <= x < end), key)
    return key


def footer(win, controls, key_attr, source='', *, scroll=False, row=None, right_edge=None, base=curses.A_NORMAL):
    """Paint shortcuts and return hit ranges for their colored cells."""
    height, width = win.getmaxyx()
    row = height - 1 if row is None else row
    right_edge = width - 1 if right_edge is None else right_edge
    available = max(0, right_edge - LEFT_MARGIN)
    entries = []
    for key, label in controls:
        index = label.lower().find(key.lower()) if len(key) == 1 and key.isalnum() else -1
        if index >= 0:
            label = label[:1].upper() + label[1:]
            entries.append((label[:index], label[index:index + 1], label[index + 1:], ''))
        else:
            entries.append(('', key, '', ' ' + label if label else ''))
    if scroll:
        entries[1:1] = [('', 'T', 'op', ''), ('', 'B', 'ottom', ''), ('', '↑↓', '', ' scroll')]
    if not entries:
        return ()
    minimum = sum(1 + cell_width(before + key + after) for before, key, after, _ in entries) - 1
    source_size = min(cell_width(source), max(0, available - minimum - 2))
    help_size = max(0, available - source_size - (2 if source_size else 0))
    gap = '  ' if minimum + len(entries) - 1 <= help_size else ' '
    help_items, used = [], 0
    for entry in entries:
        separator = gap if help_items else ''
        size = len(separator) + sum(cell_width(part) for part in entry[:3])
        if used + size <= help_size:
            help_items.append((separator, *entry))
            used += size

    x = LEFT_MARGIN

    def span(text, attr=base):
        nonlocal x
        remaining = LEFT_MARGIN + help_size - x
        if remaining > 0:
            length = cell_width(text)
            size = min(remaining, length)
            if size:
                win.addstr(row, x, text if size == length else fit_text(text, remaining), attr)
                x += size

    spare = help_size - used
    hits = []
    for separator, before, key, after, description in help_items:
        span(separator + before)
        for text, code in shortcut_spans(key):
            start = x
            span(text, key_attr if code is not None else base)
            if code is not None and x > start:
                hits.append((start, x, code))
        span(after)
        label_size = cell_width(description)
        if description and label_size <= spare:
            span(description)
            spare -= label_size
    if source_size:
        win.addstr(row, LEFT_MARGIN + available - source_size, fit_text(source, source_size), base)
    return hits


def prompt(win, label, limit=180, *, initial='', strip=True):
    win.timeout(-1)
    value = initial
    while True:
        height, width = win.getmaxyx()
        win.move(height - 1, 0)
        win.clrtoeol()
        text = label + value
        if cell_width(text) > width - LEFT_MARGIN - 1:
            space = max(0, width - LEFT_MARGIN - 2)
            end = len(text)
            start = max(0, end - space)
            while start < end and cell_width(text[start:]) > space:
                start += 1
            text = '…' + text[start:]
        put(win, height - 1, text)
        key = win.get_wch()
        if key in ('\n', '\r', curses.KEY_ENTER):
            return value.strip() if strip else value
        if key == '\x1b':
            return None
        if key in ('\b', '\x7f', curses.KEY_BACKSPACE):
            value = value[:-1]
        elif isinstance(key, str) and key.isprintable() and len(value) < limit:
            value += key


def period_dialog(win, db, dates, active, chrome, key_attr):
    win.timeout(-1)

    hits = ()

    def draw(rows, pos, message):
        nonlocal hits
        win.erase()
        title(win, 'Period')
        tabs(win, 1, MAIN_TABS, active, chrome, enabled=False, trailing=date_spans(dates, chrome, curses.A_NORMAL))
        header(win, chrome, 'Period')
        height, _ = win.getmaxyx()
        page = max(1, height - 5)
        start = pos // page * page
        for index, label in enumerate(rows[start:start + page], start):
            put(win, 3 + index - start, label, chrome.highlight if index == pos else curses.A_NORMAL)
        put(win, height - 2, message)
        hits = footer(win, (('Enter', 'select'), ('Esc', 'back')), key_attr, scroll=len(rows) > page)
        return page

    def read_key(pos, page):
        height, width = win.getmaxyx()
        key, click = mouse_input(win.getch(), (LEFT_MARGIN, width, 3, height - 2))
        key = shortcut_input(key, click, hits, height - 1)
        if key != curses.KEY_MOUSE or click is None:
            return key, None
        x, y = click
        index = pos // page * page + y - 3
        if x >= LEFT_MARGIN and 3 <= y < 3 + page and 0 <= index < len(PERIOD_LABELS):
            return 10, index
        return key, None

    return choose_period(win, db, dates, draw, lambda label, limit: prompt(win, label, limit),
                         read_key=read_key)


def sidebar_picker(win, chrome, key_attr, *, selected_row=None, max_width=24):
    """Dim the current frame and return a picker that paints its left sidebar."""
    win.timeout(-1)
    height, width = win.getmaxyx()
    if height < 5 or width < 4:
        return None
    menu_width = min(max_width, width // 2)
    last = height - 1
    for y in range(height):
        win.chgat(y, 0, width, chrome.muted_selection if y == selected_row else chrome.muted)

    def paint(y, text, attr=curses.A_NORMAL):
        spans(win, y, [(' ' + fit_text(text, menu_width - 2), attr), ('│', chrome.muted_selection)])

    def pick(heading, labels, pos):
        scroll = len(labels) > height - 4 and height > 5
        bottom = last - scroll
        page = bottom - 3
        hint_attr = key_attr if chrome.active_key is None else chrome.active_key
        while True:
            if not scroll:
                paint(last - 1, '')
            start = pos // page * page
            paint(2, heading, chrome.active)
            for offset in range(page):
                index = start + offset
                paint(3 + offset, labels[index] if index < len(labels) else '',
                      chrome.highlight if index == pos else curses.A_NORMAL)
            paint(last, '', chrome.active)
            controls = (('Enter', 'select'), ('Esc', 'back'))
            hits = footer(win, controls, hint_attr, row=last, right_edge=menu_width - 1, base=chrome.active)
            if scroll:
                paint(bottom, '', chrome.active)
                scroll_hits = footer(win, (), hint_attr, scroll=True, row=bottom,
                                     right_edge=menu_width - 1, base=chrome.active)
            key, click = mouse_input(win.getch(), (0, menu_width, 3, last))
            key = shortcut_input(key, click, hits, last)
            if scroll:
                key = shortcut_input(key, click, scroll_hits, bottom)
            if key == curses.KEY_RESIZE:
                return -1
            if key == 27:
                return None
            if key == curses.KEY_MOUSE:
                if click is not None:
                    x, y = click
                    index = start + y - 3
                    if 0 < x < menu_width - 1 and 3 <= y < bottom and index < len(labels):
                        return index
            elif key in ENTER_KEYS:
                return pos
            elif key in (curses.KEY_HOME, ord('t'), ord('T')):
                pos = 0
            elif key in (curses.KEY_END, ord('b'), ord('B')):
                pos = len(labels) - 1
            else:
                step = {curses.KEY_UP: -1, ord('k'): -1, curses.KEY_DOWN: 1, ord('j'): 1,
                        curses.KEY_PPAGE: -page, curses.KEY_NPAGE: page}.get(key, 0)
                pos = max(0, min(len(labels) - 1, pos + step))

    return pick


def sort_dialog(win, fields, current, chrome, key_attr, *, selected_row=None):
    pick = sidebar_picker(win, chrome, key_attr, selected_row=selected_row)
    if pick is None:
        return None
    pos = next(i for i, (field, _, _) in enumerate(fields) if field == current.field)
    while True:
        chosen = pick('Sort by', [label for _, label, _ in fields], pos)
        if chosen in (None, -1):
            return None
        pos = chosen
        field, label, default_descending = fields[pos]
        descending = current.descending if field == current.field else default_descending
        direction = pick(f'Sort: {label}', ('Descending', 'Ascending'), 0 if descending else 1)
        if direction == -1:
            return None
        if direction is not None:
            return SortOrder(field, direction == 0)


def dashboard_key(win, dashboard, dates, chrome, key_attr):
    height, _ = win.getmaxyx()
    body_height = max(0, height - 5)
    limit = max(1, (body_height - body_height // 2 - 2) // 2)
    if dashboard.recent_limit != limit:
        dashboard.recent_limit = limit
        dashboard.dates = None
    if dashboard.dates != dates:
        dashboard.refresh(dates)
    dashboard.advance()
    win.erase()
    title(win, 'Dashboard')
    tabs(win, 1, MAIN_TABS, 1, chrome, trailing=date_spans(dates, chrome, key_attr))
    header(win, chrome, 'All source observations')
    hits = footer(win, (('←→', 'tab'), ('r', 'refresh'), ('q', 'quit')), key_attr)
    dashboard.draw(win, chrome, key_attr)
    progress = dashboard.progress
    status = parse_status(None, progress.records_parsed, progress.files, None, progress.failures,
                          'Scanning' if dashboard.pending else '')
    if dashboard.stats.error_lower_bound:
        status += ' | ERR lower bound'
    if dashboard.stats.traffic_lower_bound:
        status += ' | Traffic lower bound'
    put(win, win.getmaxyx()[0] - 2, status)
    win.timeout(10 if dashboard.pending else -1)
    key, click = mouse_input(win.getch())
    key = shortcut_input(key, click, hits, height - 1)
    if click == (LEFT_MARGIN, 4 + body_height // 2) and click[1] < height - 2:
        key = ord('t')
    key = main_navigation(win, key, dates, chrome, key_attr, click)
    if key == ord('r'):
        dashboard.refresh(dates)
    elif key in (ord('t'), ord('T')):
        pick = sidebar_picker(win, chrome, key_attr, max_width=28)
        if pick is not None:
            chosen = pick('Top rankings', tuple(mode.title for mode in RANK_MODES), dashboard.rank_index)
            if chosen not in (None, -1) and chosen != dashboard.rank_index:
                dashboard.select_rank(chosen)
    return key


def filter_dialog(win, db, dates, tree, chrome, key_attr):
    nodes = [tag for (tag,) in db.execute('SELECT DISTINCT tag FROM daily WHERE day BETWEEN ? AND ?',
                                         tuple(day.isoformat() for day in dates))]
    win.timeout(-1)
    hits = ()

    def draw(heading, rows, pos, controls, message=''):
        nonlocal hits
        win.erase()
        title(win, heading)
        tabs(win, 1, MAIN_TABS, 0, chrome, enabled=False, trailing=date_spans(dates, chrome, curses.A_NORMAL))
        header(win, chrome)
        height, _ = win.getmaxyx()
        page = max(1, height - 5)
        start = pos // page * page
        for index, text in enumerate(rows[start:start + page], start):
            put(win, 3 + index - start, text, chrome.highlight if pos == index else curses.A_NORMAL)
        put(win, height - 2, message or f'{pos + 1 if rows else 0}/{len(rows)}')
        controls = [entry.partition(' ')[::2] for entry in controls.split('  ')
                    if not entry.startswith('↑↓')]
        if heading == 'Filter':
            order = {'s': 0, 'Esc': 1, 'a': 2, 'g': 3}
            controls.sort(key=lambda pair: order.get(pair[0], 4))
        hits = footer(win, controls, key_attr, scroll=len(rows) > page)
        return page

    def read_key():
        height, width = win.getmaxyx()
        key, click = mouse_input(win.getch(), (LEFT_MARGIN, width, 3, height - 2))
        return shortcut_input(key, click, hits, height - 1)

    def ask(label, limit, initial=''):
        return prompt(win, label, limit, initial=initial, strip=False)

    return edit_filter(read_key, draw, ask, tree, nodes)


def filter_results(win, db, state, dates, source, host, tree, base, chrome, key_attr):
    """Evaluate a draft without changing the currently displayed results."""
    view = FilteredView(db, state, dates, source, host, tree, base)
    win.erase()
    title(win, 'Filter')
    tabs(win, 1, MAIN_TABS, 0, chrome, enabled=False, trailing=date_spans(dates, chrome, curses.A_NORMAL))
    header(win, chrome)
    put(win, 3, 'Scanning retained requests…')
    hits = footer(win, (('Esc/c', 'cancel'),), key_attr)
    win.refresh()
    win.timeout(0)
    try:
        with closing(view.scan()) as steps:
            deadline = time.monotonic() + 0.04
            for _ in steps:
                if time.monotonic() < deadline:
                    continue
                key, click = mouse_input(win.getch())
                if shortcut_input(key, click, hits, win.getmaxyx()[0] - 1) in (27, ord('c')):
                    return None
                put(win, 3, f'Filtering… {view.records_parsed:,} records in {view.files:,} files')
                win.refresh()
                deadline = time.monotonic() + 0.04
    finally:
        win.timeout(-1)
    return view


def load_request(state, reference):
    """Read one original record on demand; list entries retain only its locator."""
    source, tag, path, index = reference
    if not isinstance(index, int) or index < 0:
        raise ValueError('Invalid record reference')
    with open_archive(state, path) as stream:
        if source == 'teo':
            data = stream.read(MAX_LOG + 1)
            if len(data) > MAX_LOG:
                raise ValueError('Archive exceeds the size limit')
            try:
                fields = next(edge_archive_objects(data, path, start=index))
            except StopIteration:
                raise ValueError('Selected record is no longer available') from None
            if not isinstance(fields, dict):
                raise ValueError('Selected record is unavailable or invalid')
        else:
            if source == 'nginx' and hasattr(stream, 'seek_record'):
                stream.seek_record(index)
                lines_to_read = 1
            else:
                lines_to_read = index + 1
            consumed = 0
            for _ in range(lines_to_read):
                line = stream.readline(MAX_LOG - consumed + 1)
                consumed += len(line)
                if consumed > MAX_LOG:
                    raise ValueError('Archive exceeds the size limit')
                if not line:
                    raise ValueError('Selected record is no longer available')
            if source == 'nginx' and line.lstrip().startswith(b'{'):
                fields = json.loads(line)
                if not isinstance(fields, dict):
                    raise ValueError('Selected record is unavailable or invalid')
            else:
                fields = nginx_record(line) if source == 'nginx' else None
                fields = dict(fields or {})
                fields['Raw record'] = line.decode('utf-8', 'replace').rstrip('\r\n')
    return {'Source': source, 'Node/feed': tag, 'Archive': str(path),
            'Archive record': index + 1, 'Fields': fields}


def wrap_details(text, width):
    """Wrap using the same terminal-cell widths as put, keeping long fields readable."""
    width = max(2, width)
    lines = []
    for original in text.split('\n'):
        chars, used = [], 0
        for char in original:
            char = char if char.isprintable() else ' '
            cells = cell_width(char)
            if chars and used + cells > width:
                lines.append(''.join(chars))
                chars, used = [], 0
            chars.append(char)
            used += cells
        lines.append(''.join(chars))
    return lines


def copy_value(value, output=None):
    """Send the complete selected value to the local terminal clipboard via OSC 52."""
    if output is None:
        output = sys.stdout
    encoded = base64.b64encode(value.encode('utf-8')).decode('ascii')
    output.write(f'\x1b]52;c;{encoded}\x1b\\')
    output.flush()


def related_document(state, document, references):
    related = []
    failed = 0
    for other, basis in references:
        try:
            related.append({**load_request(state, other), 'Association': basis})
        except (OSError, EOFError, ValueError, TypeError, RecursionError, zlib.error):
            failed += 1
    if related:
        document = {**document, 'Related logs': related}
    return document, failed


def duration_tone(milliseconds):
    if milliseconds is None or not math.isfinite(milliseconds) or milliseconds < 0:
        return None
    if 0 < milliseconds < 100:
        return 'good'
    if milliseconds < 300:
        return 'neutral'
    return 'warning' if milliseconds < 1000 else 'bad'


def cache_tone(cache):
    states = set(cache.lower().replace(',', ' ').replace(':', ' ').split())
    if states & {'miss', 'expired'}:
        return 'bad'
    if states & {'bypass', 'stale', 'updating', 'revalidated', 'dynamic', 'refresh'}:
        return 'warning'
    return 'good' if 'hit' in states else None


def field_tone(label, value, timed_out=False):
    label = label.partition(' (')[0]
    if label in ('Status', 'Upstream Status'):
        return 'bad' if timed_out and label == 'Status' else status_text_tone(value)
    if label == 'Exception' and timed_out:
        return 'bad'
    if label == 'Cache':
        return cache_tone(value.lower())
    if label in ('Duration', 'Edge Time', 'DNS', 'Send Headers', 'TCP Connect', 'TLS Handshake',
                 'Wait Headers', 'Upstream Duration'):
        matches = re.findall(r'(?<![\w.-])([0-9]+(?:\.[0-9]+)?)\s*(ms|s)\b', value)
        tones = {duration_tone(float(number) * (1000 if unit == 's' else 1)) for number, unit in matches}
        return next((tone for tone in ('bad', 'warning', 'neutral', 'good') if tone in tones), None)
    return None


def detail_rows(sections, opened, width, key_width):
    value_width = max(2, width - key_width - 9)
    rows, headings = [], []
    for i, (name, fields) in enumerate(sections):
        headings.append(len(rows))
        rows.append((('▾ ' if i in opened else '▸ ') + f'{name} ({len(fields)})', '', None, None, len(rows)))
        if i in opened:
            for label, value, timed_out in fields:
                parts = wrap_details(value, value_width)
                tone = field_tone(label, value, timed_out)
                first = len(rows)
                rows.extend((fit_text(label if j == 0 else '', key_width), part, value, tone, first)
                            for j, part in enumerate(parts))
    return rows, headings


def draw_detail_row(win, y, row, selected, chrome, key_attr):
    label, line, value, tone, _ = row
    base = chrome.highlight if selected else curses.A_NORMAL
    if value is None:
        put(win, y, label, base)
        return
    if selected:
        put(win, y, '', base)
    x = 1
    value_attr = value_style(tone, selected, chrome, key_attr, chrome.selected_value if selected else chrome.year)
    spans(win, y, [(label, chrome.selected_key if selected else chrome.date), ('  ', base),
                   (line, value_attr)], x=x)
    _, width = win.getmaxyx()
    if selected and width >= 18:
        spans(win, y, [('C', chrome.selected_copy), ('opy', base)], x=width - 5)


def request_view(win, state, reference, *, key_attr=curses.A_NORMAL, chrome=ChromeColors(),
                 breadcrumb=(), dates=None, resolve=None):
    source, tag = reference[:2]
    levels = (*breadcrumb, 'Request details')
    date_label = date_spans(dates, chrome, curses.A_NORMAL) if dates else ()
    win.erase()
    title(win, *levels)
    tabs(win, 1, MAIN_TABS, 0, chrome, enabled=False, trailing=date_label)
    tabs(win, 2, DETAIL_TABS, 0, chrome, enabled=False)
    header(win, chrome, 'KEY  VALUE', row=DETAIL_HEADER_ROW)
    put(win, DETAIL_BODY_ROW, 'Loading selected archive record...')
    win.refresh()
    message = ''
    try:
        document = load_request(state, reference)
        if resolve is not None:
            references, message = resolve(reference, document['Fields'])
            document, failed = related_document(state, document, references)
            if failed:
                message = (message + ' | ' if message else '') + f'{failed} related logs unavailable'
        raw_text = None
        sections = request_sections(document, with_timeout=True)
        identifier = document['Fields'].get('RequestID') or document['Fields'].get('request_id')
        if isinstance(identifier, str) and identifier not in ('', '-'):
            levels = (*breadcrumb, identifier)
        else:
            uri = document['Fields'].get('request_uri') or document['Fields'].get('RequestUrl')
            if isinstance(uri, str) and uri not in ('', '-'):
                levels = (*breadcrumb, uri.split('?', 1)[0].split('#', 1)[0])
        error = ''
    except (OSError, EOFError, ValueError, TypeError, RecursionError, zlib.error) as exc:
        error = f'Unable to read request details: {exc}'
        raw_text, sections = error, []
    active, cursor = 0, 0
    shared = False
    opened = set()
    tops = [0, 0]
    longest_key = max((cell_width(label) for _, fields in sections for label, *_ in fields), default=3)
    layout = None
    win.timeout(-1)
    while True:
        height, width = win.getmaxyx()
        size = max(1, height - DETAIL_BODY_ROW - 2)
        key = width, active, frozenset(opened)
        if layout != key:
            key_width = min(max(3, longest_key), 24, max(3, (width - 9) // 2))
            if raw_text is None and active:
                raw_text = json.dumps(document, ensure_ascii=False, indent=2)
            lines, headings = [], []
            if active or error:
                lines = wrap_details(raw_text, max(2, width - 2))
            else:
                lines, headings = detail_rows(sections, opened, width, key_width)
            layout = key
        top = max(0, min(tops[active], max(0, len(lines) - size)))
        if headings:
            cursor = max(0, min(cursor, len(lines) - 1))
            selected_line = lines[cursor][4]
            top = min(top, cursor) if cursor < top else max(top, cursor - size + 1)
        tops[active] = top
        win.erase()
        title(win, *levels)
        tabs(win, 1, MAIN_TABS, 0, chrome, enabled=False, trailing=date_label)
        tabs(win, 2, DETAIL_TABS, active, chrome)
        header(win, chrome, fit_text('KEY', key_width) + '  VALUE', row=DETAIL_HEADER_ROW)
        section = bisect_right(headings, cursor) - 1
        for offset, line in enumerate(lines[top:top + size], DETAIL_BODY_ROW):
            if headings:
                draw_detail_row(win, offset, line, top + offset - DETAIL_BODY_ROW == selected_line, chrome, key_attr)
            else:
                put(win, offset, line)
        value = lines[cursor][2] if headings and top <= selected_line < top + size else None
        position = f'{top + 1 if lines else 0}–{min(top + size, len(lines))}/{len(lines)}'
        put(win, height - 2, f'{position} | {message}' if message else position)
        controls = [('←→', 'tab'), ('Esc/q', 'back')]
        if not active and sections:
            controls.insert(1, ('Enter', 'expand/collapse'))
            if 'Related logs' in document:
                controls.insert(1, ('m', 'Merge off' if shared else 'Merge fields'))
        hits = footer(win, controls, key_attr, f'{source}/{tag}', scroll=len(lines) > size)
        key, click = mouse_input(win.getch(), (LEFT_MARGIN, width, DETAIL_BODY_ROW, height - 2))
        key = shortcut_input(key, click, hits, height - 1)
        if value is not None and width >= 18 and click == (width - 5, DETAIL_BODY_ROW + selected_line - top):
            key = ord('c')
        if key in (27, ord('q')):
            return
        if key in TAB_KEYS:
            active = tab_choice(key, active, DETAIL_TABS, 2)
            continue
        if key == curses.KEY_MOUSE:
            if click is not None and click[1] == 2:
                tab = clicked_tab(click[0], DETAIL_TABS)
                if tab is not None:
                    active = tab
            continue
        if key in (ord('m'), ord('M')) and not active and sections and 'Related logs' in document:
            shared = not shared
            sections = request_sections(document, merged=shared, with_timeout=True)
            cursor, opened, layout = 0, set(), None
            longest_key = max((cell_width(label) for _, fields in sections for label, *_ in fields), default=3)
            tops[0] = 0
            continue
        if key in (ord('c'), ord('C')) and value is not None:
            try:
                copy_value(value)
                message = 'Copy sent to terminal'
            except (OSError, UnicodeError):
                message = 'Clipboard write failed'
            continue
        if key in ENTER_KEYS and not active and sections:
            if section in opened:
                opened.remove(section)
            else:
                opened.add(section)
            cursor = headings[section]
            continue
        if key in (curses.KEY_HOME, curses.KEY_END, ord('t'), ord('T'), ord('b'), ord('B')):
            start = key in (curses.KEY_HOME, ord('t'), ord('T'))
            tops[active] = 0 if start else max(0, len(lines) - size)
            if headings:
                cursor = 0 if start else len(lines) - 1
            continue
        step = {curses.KEY_UP: -1, ord('k'): -1, curses.KEY_DOWN: 1, ord('j'): 1,
                curses.KEY_NPAGE: size, ord(' '): size, curses.KEY_PPAGE: -size}.get(key, 0)
        if headings:
            cursor += step
            if key in (curses.KEY_NPAGE, curses.KEY_PPAGE, ord(' ')):
                tops[active] += step
        else:
            tops[active] += step


def request_layout(width):
    if width >= 60:
        return (14, 4, 5, 8, 8, 7), 1
    if width >= 49:
        return (8, 4, 5, 6, 6, 7), 1
    if width >= 40:
        return (8, 4, 5, 0, 6, 6), 1
    return (8, 4, 5, 0, 0, 4), 1


def request_line(cells, layout):
    widths, gap = layout
    return (' ' * gap).join([*(fit_text(value, width, 'right' if i in (1, 3, 4) else 'left')
                               for i, (value, width) in enumerate(zip(cells, widths)) if width), cells[-1]])


def compact_size(size, width, *, partial=False):
    if size is None:
        return '-'
    if partial and size >= 1000:
        unit = 1
        while unit < 6 and size >= 1000 ** (unit + 1):
            unit += 1
        tenths = size * 10 // 1000 ** unit
        label = f'{tenths // 10}.{tenths % 10} {("KB", "MB", "GB", "TB", "PB", "EB")[unit - 1]}'
    else:
        label = format_traffic(size)
    if len(label) > width:
        label = label.replace(' ', '')
        if size >= 1000 and len(label) > width:
            label = label.removesuffix('B')
    return label


def compact_duration(milliseconds, width):
    if milliseconds is None:
        return '-'
    if milliseconds < 999.5:
        if 0 < milliseconds < 0.1:
            return '<0.1ms'
        text = f'{milliseconds:.1f}'.rstrip('0').rstrip('.') + 'ms'
        return text if len(text) <= width else f'{milliseconds:.0f}ms'
    elapsed, unit = milliseconds / 1000, 's'
    for divisor, next_unit in ((60, 'm'), (60, 'h'), (24, 'd')):
        if elapsed < divisor:
            break
        elapsed /= divisor
        unit = next_unit
    return f'{elapsed:.1f}{unit}' if elapsed < 1000 else '>999d'


def draw_request_row(win, y, row, layout, selected, chrome, key_attr):
    stamp, code, cache, size, elapsed, method, path, *flags = row
    widths, gap = layout
    base = chrome.highlight if selected else curses.A_NORMAL
    status = str(code)
    cache_label = {'revalidated': 'reval', 'updating': 'upd', 'dynamic': 'dyn', 'expired': 'exp',
                   'bypass': 'byp'}.get(cache, cache)
    cells = (stamp.strftime('%H:%M:%S' if widths[0] == 8 else '%m-%d %H:%M:%S'), status, cache_label,
             compact_size(size, widths[3], partial=bool(len(flags) > 1 and flags[1])),
             compact_duration(elapsed, widths[4]), method, path)
    put(win, y, request_line(cells, layout), base)
    status_x = LEFT_MARGIN + widths[0] + gap
    status_attr = value_style(status_tone(code, bool(flags and flags[0])), selected, chrome, key_attr, base)
    cache_attr = value_style(cache_tone(cache), selected, chrome, key_attr, base)
    spans(win, y, [(status, status_attr)], x=status_x + max(0, widths[1] - len(status)))
    spans(win, y, [(fit_text(cache_label, widths[2]).rstrip(), cache_attr)], x=status_x + widths[1] + gap)
    if widths[4]:
        elapsed_label = cells[4]
        elapsed_x = status_x + sum(width for width in widths[1:4] if width) + gap * sum(bool(width) for width in widths[1:4])
        elapsed_x += max(0, widths[4] - cell_width(elapsed_label))
        elapsed_attr = value_style(duration_tone(elapsed), selected, chrome, key_attr, base)
        spans(win, y, [(elapsed_label, elapsed_attr)], x=elapsed_x)


def raw_view(win, db, state, dates, row, errors, merged_view=None, *, error_only=False,
             key_attr=curses.A_NORMAL, chrome=ChromeColors(), breadcrumb=(), filtered=None, on_filter=None,
             dashboard=None, on_period=None, sort_state=None):
    source, tag, host = row[:3]
    failures = 0
    mode = '5xx only' if errors else 'errors only' if error_only else 'all statuses'
    breadcrumb = (*breadcrumb, host)
    resolver = None
    if sort_state is None:
        sort_state = {'requests': DEFAULT_REQUEST_ORDER}

    def resolve(reference, fields):
        nonlocal resolver
        notice = ''
        if reference[0] not in ('teo', 'nginx'):
            return (), notice
        if merged_view is not None:
            if merged_view.failures:
                notice = f'{merged_view.failures} lookup archives unavailable'
            return merged_view.related_references(reference, fields), notice
        if resolver is None:
            window = dates[0] - timedelta(days=1), dates[1] + timedelta(days=1)
            candidate = MergedView(db, state, window, host, False)
            put(win, DETAIL_BODY_ROW, 'Finding related logs… Esc cancels')
            win.refresh()
            win.timeout(0)
            try:
                with closing(candidate.scan()) as steps:
                    deadline = time.monotonic() + 0.04
                    for _ in steps:
                        if time.monotonic() >= deadline:
                            if win.getch() in (27, ord('q')):
                                return (), 'Related search canceled'
                            deadline = time.monotonic() + 0.04
            finally:
                win.timeout(-1)
            resolver = candidate
        if resolver.failures:
            notice = f'{resolver.failures} lookup archives unavailable'
        return resolver.related_references(reference, fields), notice

    def scan():
        nonlocal failures
        if filtered is not None:
            for item in filtered.details(host, source, tag, errors, error_only, with_timeout=True):
                if item is None:
                    yield None
                    continue
                stamp, status, sent, method, path, _, _, cache, elapsed, size, reference, timed_out = item
                yield (stamp, status, cache, sent + (size or 0), elapsed, method, path, timed_out, size is None), reference
            return
        if source == 'merged':
            with closing(merged_view.details(host, errors, with_reference=True, error_only=error_only,
                                             with_cache=True, with_duration=True, with_request_size=True,
                                             with_timeout=True)) as details:
                for item in details:
                    if item is None:
                        yield None
                        continue
                    stamp, status, sent, method, path, _, _, cache, elapsed, size, timed_out, reference = item
                    if dates[0] <= stamp.date() <= dates[1]:
                        yield (stamp, status, cache, sent + (size or 0), elapsed, method, path, timed_out, size is None), reference
                    else:
                        yield None
            return

        for path in archive_paths(db, dates, source, tag):
            try:
                with open_archive(state, path) as stream:
                    for r in records(stream, source, host, errors, with_index=True, archive_path=path,
                                     error_only=error_only, with_cache=True, with_duration=True,
                                     with_request_size=True, with_timeout=True):
                        if r and dates[0] <= r[0].date() <= dates[1]:
                            stamp, status, sent, method, target, cache, elapsed, size, timed_out, index = r
                            yield (stamp, status, cache, sent + (size or 0), elapsed, method, target, timed_out,
                                   size is None), (source, tag, path, index)
                        else:
                            yield None
            except (OSError, EOFError, ValueError, zlib.error):
                failures += 1
            yield None

    with closing(scan()) as first_scan:
        matches = first_scan
        notice = ''
        lines, pos, done, active = [], 0, False, 0
        try:
            while True:
                if active:
                    k = dashboard_key(win, dashboard, dates, chrome, key_attr)
                    if k == ord('q'):
                        return
                    if k in (27, curses.KEY_LEFT):
                        active = 0
                    elif k in PERIOD_KEYS and on_period is not None and on_period(active):
                        return True
                    continue
                h, width = win.getmaxyx()
                size = max(1, h - 5)
                top = pos // size * size
                deadline = time.monotonic() + 0.04
                while not done and time.monotonic() < deadline:
                    try:
                        line = next(matches)
                        if line is not None:
                            lines.append(line)
                    except StopIteration:
                        done = True
                        sort_requests(lines, sort_state['requests'])
                win.erase()
                title(win, *breadcrumb)
                tabs(win, 1, MAIN_TABS, 0, chrome, trailing=date_spans(dates, chrome, key_attr))
                layout = request_layout(width)
                widths, gap = layout
                path_width = max(0, width - LEFT_MARGIN - sum(widths) - gap * sum(bool(w) for w in widths))
                columns = header_columns((field for field, _, _ in REQUEST_SORTS), REQUEST_LABELS,
                                         (*widths, path_width), gap, (1, 3, 4))
                sorted_header(win, chrome, columns, sort_state['requests'])
                visible = lines if done else ()
                for offset, (line, _) in enumerate(visible[top:top + size]):
                    draw_request_row(win, offset + 3, line, layout, pos == top + offset, chrome, key_attr)
                searching = not done
                read_failures = merged_view.failures if source == 'merged' else failures
                status = f'{read_failures} read failures | {mode}' if read_failures else mode
                if filtered is not None:
                    status += ' | Filter on'
                counter = (f'{len(lines)}/scanning requests' if searching else
                           f'{pos + 1 if lines else 0}/{len(lines)} requests')
                left_width = max(0, width - cell_width(counter) - LEFT_MARGIN - 3)
                put(win, h-2, notice or status, limit=left_width)
                spans(win, h-2, [(counter, curses.A_NORMAL)],
                      x=max(LEFT_MARGIN, width - 1 - cell_width(counter)))
                controls = [('s', 'Sort'), ('Esc/q', 'back'), ('←→', 'tab')]
                if visible:
                    controls.insert(0, ('Enter', 'details'))
                if on_filter is not None:
                    controls.insert(0, ('f', 'Filter'))
                hits = footer(win, controls, key_attr, ('[f] ' if filtered is not None else '') + f'{source}/{tag}',
                              scroll=len(visible) > size)
                win.timeout(10 if searching else -1)
                k, click = mouse_input(win.getch(), (LEFT_MARGIN, width, 3, h - 2))
                k = shortcut_input(k, click, hits, h - 1)
                if click is not None and LEFT_MARGIN <= click[0] < width and 3 <= click[1] < h - 2:
                    clicked = top + click[1] - 3
                    if clicked < len(visible):
                        pos = clicked
                    continue
                k = main_navigation(win, k, dates, chrome, key_attr, click)
                order = clicked_order(click, columns, sort_state['requests'], REQUEST_SORTS)
                notice = ''
                if k in (27, ord('q')):
                    return
                if k == curses.KEY_RIGHT and dashboard is not None:
                    active = 1
                    continue
                if k in PERIOD_KEYS and on_period is not None:
                    if on_period(active):
                        return False
                    continue
                if k in (ord('s'), ord('S')) or order is not None:
                    if order is None:
                        order = sort_dialog(win, REQUEST_SORTS, sort_state['requests'], chrome, key_attr,
                                            selected_row=3 + pos - top if visible else None)
                    if order is not None and order != sort_state['requests']:
                        reference = lines[pos][1] if done and lines else None
                        sort_state['requests'] = order
                        if done:
                            sort_requests(lines, order)
                            pos = next((i for i, entry in enumerate(lines) if entry[1] == reference), 0)
                    continue
                if k == ord('f') and on_filter is not None:
                    applied, updated, updated_base, notice = on_filter()
                    if applied:
                        matches.close()
                        filtered, merged_view = updated, updated_base
                        matches = scan()
                        lines, pos, done, failures = [], 0, False, 0
                    continue
                if k in ENTER_KEYS and visible:
                    request_view(win, state, lines[pos][1], key_attr=key_attr, chrome=chrome,
                                 breadcrumb=breadcrumb, dates=dates, resolve=resolve)
                    continue
                if not done:
                    continue
                if k in (curses.KEY_HOME, ord('t'), ord('T')):
                    pos = 0
                    continue
                if k in (curses.KEY_END, ord('b'), ord('B')):
                    pos = max(0, len(lines) - 1)
                    continue
                step = {curses.KEY_NPAGE:size, ord(' '):size, curses.KEY_PPAGE:-size,
                        curses.KEY_UP:-1, ord('k'):-1, curses.KEY_DOWN:1, ord('j'):1}.get(k, 0)
                pos = max(0, min(pos + step, max(0, len(lines) - 1)))
        finally:
            matches.close()
            win.timeout(-1)


def viewer(win, db, state, dates, source, host, errors, *, error_only=False):
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    try:
        curses.mousemask(curses.BUTTON1_CLICKED | WHEEL_UP | WHEEL_DOWN)
    except curses.error:
        pass
    key_attr, palette = setup_colors()
    chrome = setup_chrome()
    colors = {}
    sources = ('merged', 'all', 'nginx', 'teo', 'qcloud')
    source = source or 'merged'
    mode = '5xx' if errors else 'err' if error_only else 'all'
    scope, root_selection = None, None
    notice, pos, dirty = '', 0, True
    merged_view, scan, cancelled = None, None, False
    base_rows, totals, rows = [], {}, []
    cache_counts = {}
    error_gap = 0
    layout_rows, layout_width = None, 0
    filter_tree, filtered = Group('AND', ()), None
    filter_draft = None
    shown_context = (dates, source, host)
    dashboard = Dashboard(db, state)
    sort_state = {'sites': DEFAULT_SITE_ORDER, 'requests': DEFAULT_REQUEST_ORDER}

    active = 0
    def project(selection=None, stream=None):
        nonlocal rows, pos
        rows = site_rows(base_rows, totals, scope, mode, cache_counts)
        if sort_state['sites'] != DEFAULT_SITE_ORDER:
            sort_sites(rows, sort_state['sites'])
        pos = next((i for i, row in enumerate(rows)
                    if row.as_raw() == selection or (row.source, row.tag) == stream), 0)

    def run_filter(tree, base):
        return filter_results(win, db, state, dates, source, host, tree, base, chrome, key_attr)

    def install_filter(view):
        nonlocal filtered, merged_view, scan, base_rows, totals, cache_counts, cancelled, error_gap
        if scan is not None:
            scan.close()
        filtered, merged_view, scan, cancelled = view, view.base, None, False
        base_rows, totals = view.rows, view.error_counts
        cache_counts = view.cache_counts
        error_gap = 0
        project()

    def change_filter():
        nonlocal filter_tree, filter_draft, filtered, merged_view, scan, base_rows, totals, cache_counts, cancelled, error_gap
        draft = filter_draft if filter_draft is not None else filter_tree
        try:
            draft = filter_dialog(win, db, dates, draft, chrome, key_attr)
            if draft is None or draft == filter_tree:
                filter_draft = None
                return False, filtered, merged_view, ''
            compiled = compile_filter(draft)
            if not compiled.active and filtered is None:
                filter_tree, filter_draft = draft, None
                return False, filtered, merged_view, 'Filter cleared'
            if compiled.active:
                view = run_filter(draft, merged_view)
                if view is None:
                    return False, filtered, merged_view, 'Filter canceled'
                install_filter(view)
            else:
                unfiltered_rows, unfiltered_totals, unfiltered_cache = (
                    (merged_view.rows, {('merged', 'all', name): count for name, count in merged_view.error_totals.items()},
                     merged_view.cache_counts) if source == 'merged' else summary(db, dates, source, host))
                error_gap = error_gap_count(db, dates, source, host)
                if scan is not None:
                    scan.close()
                filtered, scan, cancelled = None, None, False
                base_rows, totals, cache_counts = unfiltered_rows, unfiltered_totals, unfiltered_cache
                project()
        except (FilterError, sqlite3.Error) as exc:
            filter_draft = draft
            return False, filtered, merged_view, str(exc)
        filter_tree, filter_draft = draft, None
        return True, filtered, merged_view, 'Filter applied' if filtered is not None else 'Filter cleared'

    def change_period(page):
        nonlocal dates, dirty
        chosen = period_dialog(win, db, dates, page, chrome, key_attr)
        if chosen is None or chosen == dates:
            return False
        dates, dirty = chosen, True
        return True


    try:
        while True:
            if active:
                k = dashboard_key(win, dashboard, dates, chrome, key_attr)
                if k == ord('q'):
                    return
                if k in (27, curses.KEY_LEFT):
                    active = 0
                elif k in PERIOD_KEYS:
                    change_period(active)
                continue
            if dirty and filtered is not None:
                try:
                    refreshed = run_filter(filter_tree, None)
                    if refreshed is None:
                        raise FilterError('Filter refresh canceled')
                    install_filter(refreshed)
                    shown_context = (dates, source, host)
                except (FilterError, sqlite3.Error) as exc:
                    dates, source, host = shown_context
                    notice = str(exc)
                dirty = False
            if dirty:
                if scan is not None:
                    scan.close()
                scan, merged_view, cancelled = None, None, False
                error_gap = error_gap_count(db, dates, source, host)
                if source == 'merged':
                    merged_view = MergedView(db, state, dates, host, False)
                    scan = merged_view.scan()
                    base_rows, totals, cache_counts = [], {}, {}
                else:
                    base_rows, totals, cache_counts = summary(db, dates, source, host)
                project()
                dirty = False
                shown_context = (dates, source, host)

            if scan is not None:
                deadline = time.monotonic() + 0.04
                while time.monotonic() < deadline:
                    try:
                        next(scan)
                    except StopIteration:
                        pass
                    else:
                        if not merged_view.done:
                            continue
                    scan.close()
                    scan = None
                    base_rows = merged_view.rows
                    totals = {('merged', 'all', name): count for name, count in merged_view.error_totals.items()}
                    cache_counts = merged_view.cache_counts
                    project()
                    break

            loading = scan is not None
            h, width = win.getmaxyx()
            size = max(1, h - 5)
            top = pos // size * size
            selected = rows[pos] if rows else None
            selected_stream = (selected.source, selected.tag) if selected else None
            win.erase()
            title(win, *((scope,) if scope else ()))
            dates_on_tabs = date_spans(dates, chrome, key_attr)
            tabs(win, 1, MAIN_TABS, active, chrome, trailing=dates_on_tabs)
            columns = ()
            if width >= 20:
                if layout_rows is not rows or layout_width != width:
                    widths = table_layout(width, rows)
                    layout_rows, layout_width = rows, width
                columns = header_columns(SITE_COLUMNS, SITE_LABELS, widths, 2, (1, 2, 3, 4))
                sorted_header(win, chrome, columns, sort_state['sites'])
                for i, row in enumerate(rows[top:top+size], top):
                    attr = curses.A_NORMAL
                    if palette and row.source != 'merged':
                        name = f'{row.source}/{row.tag}'
                        if name not in colors:
                            colors[name] = palette[source_seed(name) % len(palette)]
                        attr = colors[name]
                    put(win, i-top+3, table_line(row, widths), chrome.highlight if i == pos else attr)
            else:
                header(win, chrome)

            position = f'{pos+1}/{len(rows)}' if rows else '0/0'
            activity = 'Scanning' if loading else 'Scan canceled' if cancelled else ''
            progress = filtered if filtered is not None else merged_view
            status = parse_status(position, progress.records_parsed if progress else 0,
                                  progress.files if progress else 0, progress.merged if progress else 0,
                                  progress.failures if progress else 0, activity)
            filters = ['Errors only' if mode == 'err' else '5xx only'] if mode != 'all' else []
            if filtered is not None:
                filters.insert(0, 'Filter on')
            if host:
                filters.append(f'Match: {host}')
            if filters:
                status += ' | ' + ' | '.join(filters)
            if error_gap:
                status += ' | ERR lower bound'
            if scope is not None and selected is not None and selected.traffic_lower_bound:
                status += ' | Traffic lower bound'
            put(win, h-2, notice or status)
            controls = [('Enter', 'open')] if rows else []
            controls.extend((('f', 'Filter'), ('s', 'Sort')))
            if scope is not None:
                controls.append(('Esc', 'back'))
            controls.append(('q', 'quit'))
            if loading:
                controls.append(('c', 'cancel'))
            controls.extend((('e', 'errors'), ('5', '5xx'), ('r', 'refresh'), ('←→', 'tab'),
                             ('Tab', 'source'), ('/', 'host')))
            label = '/'.join(selected_stream) if selected_stream else 'merged/all' if source == 'merged' else source
            if filtered is not None:
                label = '[f] ' + label
            hits = footer(win, controls, key_attr, label, scroll=len(rows) > size)
            win.timeout(10 if loading else -1)
            k, click = mouse_input(win.getch(), (LEFT_MARGIN, width, 3, h - 2))
            k = shortcut_input(k, click, hits, h - 1)
            if click is not None and LEFT_MARGIN <= click[0] < width and 3 <= click[1] < h - 2:
                clicked = top + click[1] - 3
                if clicked < len(rows):
                    pos = clicked
                continue
            k = main_navigation(win, k, dates, chrome, key_attr, click)
            order = clicked_order(click, columns, sort_state['sites'], SITE_SORTS)
            notice = ''
            if k == ord('q') or (k == 27 and scope is None):
                return
            if k == curses.KEY_RIGHT:
                active = 1
                continue
            if k == 27 and scope is not None:
                scope = None
                project(root_selection)
                root_selection = None
            elif k == ord('c') and scan is not None:
                scan.close()
                scan, cancelled = None, True
            elif k in (ord('s'), ord('S')) or order is not None:
                if order is None:
                    order = sort_dialog(win, SITE_SORTS, sort_state['sites'], chrome, key_attr,
                                        selected_row=3 + pos - top if selected else None)
                if order is not None and order != sort_state['sites']:
                    sort_state['sites'] = order
                    project(selected.as_raw() if selected else None)
            elif k == ord('f'):
                _, _, _, notice = change_filter()
            elif k in ENTER_KEYS and selected:
                if scope is None:
                    scope, root_selection = selected.site, selected.as_raw()
                    project(stream=selected_stream)
                else:
                    dashboard_selected = raw_view(
                        win, db, state, dates, selected.as_raw(), mode == '5xx', merged_view,
                        error_only=mode == 'err', key_attr=key_attr, chrome=chrome, breadcrumb=(scope,),
                        filtered=filtered, on_filter=change_filter, dashboard=dashboard, on_period=change_period,
                        sort_state=sort_state)
                    if dashboard_selected is True:
                        active = 1
            elif k == 9:
                source = sources[(sources.index(source) + 1) % len(sources)]
                dirty = True
            elif k == ord('/'):
                tabs(win, 1, MAIN_TABS, active, chrome, enabled=False, trailing=dates_on_tabs)
                value = prompt(win, 'Host contains (blank = all, Esc cancels): ')
                if value is not None:
                    host, dirty = value, True
            elif k in PERIOD_KEYS:
                change_period(active)
            elif k in (ord('e'), ord('5')):
                target = 'err' if k == ord('e') else '5xx'
                mode = 'all' if mode == target else target
                project(selected.as_raw() if selected else None)
            elif k == ord('r'):
                dirty = True
            elif k in (curses.KEY_HOME, ord('t'), ord('T')):
                pos = 0
            elif k in (curses.KEY_END, ord('b'), ord('B')):
                pos = max(0, len(rows) - 1)
            else:
                step = {curses.KEY_DOWN:1, ord('j'):1, curses.KEY_UP:-1, ord('k'):-1,
                        curses.KEY_NPAGE:size, curses.KEY_PPAGE:-size}.get(k, 0)
                pos = max(0, min(pos+step, len(rows)-1))
    finally:
        dashboard.close()
        if scan is not None:
            scan.close()


def main():
    parser = argparse.ArgumentParser(prog='logneko', description=__doc__)
    parser.add_argument('--config', type=Path, help='Path to the site TOML file that overlays bundled defaults.')
    parser.add_argument('--state', type=Path)
    parser.add_argument('--date', type=period, metavar='START[..END]')
    parser.add_argument('--source', choices=('merged', 'all', 'nginx', 'teo', 'qcloud'))
    parser.add_argument('--host')
    filters = parser.add_mutually_exclusive_group()
    filters.add_argument('--5xx', dest='errors', action='store_true', help='show 5xx sites and requests')
    filters.add_argument('--errors', action='store_true', dest='error_only',
                         help='show serious errors (0, 408, 5xx and explicit edge timeouts)')
    args = parser.parse_args()
    config = configure(args.config)
    defaults = config['client']
    args.state = args.state or Path(defaults.get('state') or config['paths']['state'])
    args.source = args.source or defaults['source']
    args.host = args.host if args.host is not None else defaults['host']
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.exit(2, 'An interactive terminal is required; use SSH with -t.\n')
    today = datetime.now(CST).date()
    uri = (args.state / 'traffic.sqlite3').resolve().as_uri() + '?mode=ro'
    try:
        with closing(sqlite3.connect(uri, uri=True)) as db:
            curses.wrapper(viewer, db, args.state, args.date or (today-timedelta(days=defaults['days']-1), today),
                           args.source, args.host, args.errors, error_only=args.error_only)
    except (sqlite3.Error, curses.error, OSError) as exc:
        parser.exit(1, f'{parser.prog}: {exc}\n')
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
