"""Inclusive Beijing calendar periods and their shared TUI picker."""

import curses
from datetime import date, datetime, timedelta

from shared.archive import CST
from shared.config import get_config

PERIOD_LABELS = ('Default period, last {days} days', 'This Week', 'Last 30 Days', 'This Month',
                 'Last 365 Days', 'This Year', 'All Available Data', 'Custom…')


def period(value):
    start, _, end = value.strip().partition('..')
    start, end = date.fromisoformat(start), date.fromisoformat(end or start)
    if start > end or start.year < 1970 or end.year > 9997:
        raise ValueError('Enter a valid date range with the start date no later than the end date')
    return start, end


def date_choices(db, today):
    """Return the inclusive ranges for the seven non-custom choices."""
    first, last = db.execute('SELECT MIN(day), MAX(day) FROM daily').fetchone()
    available = (today, today) if first is None else (date.fromisoformat(first), date.fromisoformat(last))
    return (
        (today - timedelta(days=get_config()['client']['days'] - 1), today),
        (today - timedelta(days=today.weekday()), today),
        (today - timedelta(days=29), today),
        (today.replace(day=1), today),
        (today - timedelta(days=364), today),
        (today.replace(month=1, day=1), today),
        available,
    )


def choose_period(win, db, current, draw, ask, *, today=None, read_key=None):
    """Return the chosen date pair, or None when the picker is cancelled."""
    choices = date_choices(db, datetime.now(CST).date() if today is None else today)
    labels = (PERIOD_LABELS[0].format(days=get_config()['client']['days']), *PERIOD_LABELS[1:])
    custom = len(choices)
    pos = choices.index(current) if current in choices else custom
    message = ''
    while True:
        page = draw(labels, pos, message)
        key, clicked = read_key(pos, page) if read_key is not None else (win.getch(), None)
        if key == 27:
            return None
        if clicked is not None:
            pos = clicked
        if key in (10, 13, curses.KEY_ENTER):
            if pos != custom:
                return choices[pos]
            text = ask('Date YYYY-MM-DD or start..end: ', 22)
            message = ''
            if text is not None:
                try:
                    return period(text)
                except ValueError:
                    message = 'Enter a valid YYYY-MM-DD date or a date range in ascending order (1970–9997).'
            continue
        if key in (curses.KEY_HOME, ord('t'), ord('T')):
            pos = 0
        elif key in (curses.KEY_END, ord('b'), ord('B')):
            pos = custom
        else:
            step = {curses.KEY_UP: -1, ord('k'): -1, curses.KEY_DOWN: 1, ord('j'): 1,
                    curses.KEY_PPAGE: -page, curses.KEY_NPAGE: page}.get(key, 0)
            pos = max(0, min(custom, pos + step))
        if pos != custom:
            message = ''
