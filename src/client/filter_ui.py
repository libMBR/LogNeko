"""Keyboard editor for a request filter's immutable expression tree."""

import curses
from dataclasses import replace

from client.filter import (OPERATORS as _OPERATORS, FilterError, Group, Rule, compile_filter,
                            custom_field, describe_node, field_catalog)

_ENTER = (10, 13, curses.KEY_ENTER)
_ENUM_OPERATORS = frozenset(('contains', 'not_contains', 'is', 'is_not'))
_VALUE_PROMPTS = {
    'regex': 'Regular expression: ',
    'contains': 'Text to contain: ',
    'not_contains': 'Text not to contain: ',
    'is': 'Exact value: ',
    'is_not': 'Value to exclude: ',
    'gt': 'Greater than (number): ',
    'lt': 'Less than (number): ',
    'cidr': 'CIDR: ',
    'starts_with': 'Starts with (text prefix): ',
    'ends_with': 'Ends with (text suffix): ',
    'date_from': 'From (date/ISO/HH:MM, UTC+08): ',
    'date_to': 'Through (date/ISO/HH:MM, UTC+08): ',
}


def _walk(node, path=()):
    yield path, node
    if isinstance(node, Group):
        for i, child in enumerate(node.children):
            yield from _walk(child, (*path, i))


def _replace(node, path, new):
    if not path:
        return new
    i, *rest = path
    children = node.children
    updated = _replace(children[i], rest, new)
    return replace(node, children=children[:i] + (() if updated is None else (updated,)) + children[i + 1:])


def _step(key, page):
    return {curses.KEY_UP: -1, curses.KEY_DOWN: 1, curses.KEY_PPAGE: -page,
            curses.KEY_NPAGE: page, ord('k'): -1, ord('j'): 1}.get(key, 0)


def _pick(win, draw, title, options, *, multiple=False, selected=(), current=None, ask=None):
    read_key = win.getch if hasattr(win, 'getch') else win
    if not options:
        return None
    chosen = set(selected)
    pos = next((i for i, (_, value) in enumerate(options)
                if (current is not None and value == current) or value in chosen), 0)
    visible = options
    help_text = '↑↓ move  ' + ('Space toggle  ' if multiple else '') + 'Enter select  Esc back'
    if ask is not None:
        help_text += '  / search'
    while True:
        rows = [('[x] ' if value in chosen else '[ ] ') + label if multiple else label
                for label, value in visible]
        page = draw(title, rows, pos, help_text)
        key = read_key()
        if key == 27:
            return None
        if key == ord('/') and ask is not None:
            text = ask('Search (blank = all): ', 100)
            if text is not None:
                term = text.strip().casefold()
                visible = [(label, value) for label, value in options if term in label.casefold()
                           or isinstance(value, str) and term in value.casefold()]
                pos = 0
        elif key in _ENTER and (visible or (multiple and chosen)):
            if multiple:
                return tuple(value for _, value in options if value in chosen) if chosen else (visible[pos][1],)
            return visible[pos][1]
        elif key == ord(' ') and multiple and visible:
            value = visible[pos][1]
            chosen.symmetric_difference_update((value,))
        elif visible:
            if key in (curses.KEY_HOME, ord('t'), ord('T')):
                pos = 0
            elif key in (curses.KEY_END, ord('b'), ord('B')):
                pos = len(visible) - 1
            else:
                pos = max(0, min(len(visible) - 1, pos + _step(key, page)))


def _edit_rule(win, draw, ask, fields, previous=None):
    by_id = {field.id: field for field in fields}
    options = [(field.title, field.id) for field in fields]
    if previous and previous.field not in by_id:
        source, _, key = previous.field.partition(':')
        field = custom_field(source, key)
        by_id[field.id] = field
        options.append((field.title, field.id))
    field_id = _pick(win, draw, 'Filter > Field', [*options, ('Custom field…', '')],
                     current=previous.field if previous else None, ask=ask)
    if field_id is None:
        return None
    if not field_id:
        source = _pick(win, draw, 'Filter > Custom field source',
                       [('EdgeOne', 'teo'), ('Nginx', 'nginx'), ('Classic CDN', 'qcloud'), ('Archive', 'meta')])
        if source is None:
            return None
        key = ask('Exact archive key: ', 128)
        if not key:
            return None
        field = custom_field(source, key)
    else:
        field = by_id[field_id]
    title = f'Filter > {field.title}'
    existing = previous if previous and previous.field == field.id else None
    operator = _pick(win, draw, title, _OPERATORS,
                     current=existing.operator if existing else 'is' if field.choices else 'contains')
    if operator is None:
        return None
    values = existing.values if existing and existing.operator == operator else ()
    if operator in ('exists', 'not_exists'):
        values = ()
    elif field.choices and operator in _ENUM_OPERATORS:
        choices = list(field.choices)
        known = {value for _, value in choices}
        choices.extend((value, value) for value in values if value not in known)
        values = _pick(win, draw, title + ' > Values', [*choices, ('Other value…', None)],
                       multiple=True, selected=values, ask=ask)
        if values is not None and None in values:
            value = ask('Other value: ', 512)
            if value is None:
                return None
            values = tuple(v for v in values if v is not None) + (value,)
    else:
        value = ask(_VALUE_PROMPTS[operator], 512,
                    values[0] if values else '')
        values = None if value is None else (value,)
    return None if values is None else Rule(field.id, operator, values,
                                            negated=previous.negated if previous else False)


def edit_filter(win, draw, ask, tree, nodes):
    """Return an applied draft or None; every submenu is independently cancellable."""
    read_key = win.getch if hasattr(win, 'getch') else win
    fields = field_catalog(nodes)
    draft, pos, message = tree, 0, ''
    while True:
        flattened = list(_walk(draft))
        pos = min(pos, len(flattened) - 1)
        path, item = flattened[pos]
        rows = ['  ' * len(path) + describe_node(node) for path, node in flattened]
        page = draw('Filter', rows, pos,
                    'a rule  g group  Enter edit  n negate  x remove  c clear  s apply  Esc back', message)
        key = read_key()
        if key == 27:
            return None
        try:
            if key == ord('s'):
                compile_filter(draft)
                return draft
            message = ''
            if key in (ord('a'), ord('g')):
                group_path = path if isinstance(item, Group) else path[:-1]
                if len(group_path) >= 15:
                    message = 'Maximum filter nesting reached'
                    continue
                if len(flattened) >= 256:
                    message = 'Maximum number of filter entries reached'
                    continue
                if key == ord('a'):
                    new = _edit_rule(win, draw, ask, fields)
                else:
                    kind = _pick(win, draw, 'Filter > New group', [('AND — all match', 'AND'), ('OR — any matches', 'OR')])
                    new = Group(kind, ()) if kind else None
                if new is not None:
                    group = next(node for where, node in flattened if where == group_path)
                    draft = _replace(draft, group_path, replace(group, children=(*group.children, new)))
                    new_path = (*group_path, len(group.children))
                    pos = next(i for i, (where, _) in enumerate(_walk(draft)) if where == new_path)
            elif key in _ENTER:
                if isinstance(item, Group):
                    draft = _replace(draft, path, replace(item, kind='OR' if item.kind == 'AND' else 'AND'))
                else:
                    new = _edit_rule(win, draw, ask, fields, item)
                    if new is not None:
                        draft = _replace(draft, path, new)
            elif key == ord('n'):
                draft = _replace(draft, path, replace(item, negated=not item.negated))
            elif key == ord('x') and path:
                draft = _replace(draft, path, None)
            elif key == ord('c'):
                draft, pos = Group('AND', ()), 0
            elif key in (curses.KEY_HOME, ord('t'), ord('T')):
                pos = 0
            elif key in (curses.KEY_END, ord('b'), ord('B')):
                pos = len(flattened) - 1
            else:
                pos = max(0, min(len(flattened) - 1, pos + _step(key, page)))
        except FilterError as exc:
            message = str(exc)
