"""Semantic presentation of HTTP response states, independent of the TUI."""

import re

from shared.archive import response_error


def explicit_timeout(source, fields):
    return source == 'teo' and response_error(source, 200, fields)


def status_tone(code, timed_out=False):
    if timed_out or code in (0, 408) or 500 <= code < 600:
        return 'bad'
    if 200 <= code < 300:
        return 'good'
    if 100 <= code < 200 or 300 <= code < 400:
        return 'neutral'
    return 'warning'


def status_text_tone(value):
    codes = [int(token) for token in re.findall(r'(?<![\w.])\d{1,4}(?![\w.])', value)]
    tones = {status_tone(code) for code in codes}
    return next((tone for tone in ('bad', 'warning', 'neutral', 'good') if tone in tones), None)


def value_style(tone, selected, chrome, key_attr, default):
    if tone == 'good':
        return chrome.selected_key if selected else chrome.date
    if tone == 'neutral':
        return chrome.highlight if selected else chrome.neutral
    if tone == 'bad':
        return chrome.selected_copy if selected else key_attr
    if tone == 'warning':
        return chrome.selected_warning if selected else chrome.warning
    return default
