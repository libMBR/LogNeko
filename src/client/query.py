"""Read-only filtered summaries and request locators from retained archives."""

import zlib
from collections import defaultdict
from contextlib import closing

from client.filter import FilterError, compile_filter
from client.merge import MergedView


class FilteredView:
    """Snapshot archive scope, then publish only a fully evaluated result."""

    def __init__(self, db, state, dates, source, host, tree, base=None):
        self._predicate = compile_filter(tree)
        self._source = source
        if (source == 'merged' and base is not None and base.done and not base.failures
                and base.state == state and base.dates == dates and base._host == host.lower()):
            self._snapshot = base
        else:
            self._snapshot = MergedView(db, state, dates, host, False)
        self.base = self._snapshot if source == 'merged' else None
        self.rows, self.error_counts = [], {}
        self.cache_counts = {}
        self.done = False
        self.files = self.records_parsed = self.failures = self.merged = 0
        self._details = {}

    def scan(self):
        if self.done:
            return
        snapshot = self._snapshot
        self.files = self.records_parsed = self.failures = 0
        if self.base is not None and not snapshot.done:
            with closing(snapshot.scan()) as steps:
                yield from steps
        if self.base is not None and snapshot.failures:
            self.failures = snapshot.failures
            raise FilterError(f'Cannot filter merged traffic: {self.failures} reconciliation archive(s) unreadable')

        hosts = defaultdict(set)
        for _, source, tag, host in snapshot._scope:
            if self._source in ('all', 'merged', source):
                hosts[source, tag].add(host)
        seen = set()
        totals = defaultdict(lambda: [0, 0, 0, 0, 0, 0, 0, 0])
        details = defaultdict(list)
        for batch in snapshot._batches:
            stream = batch[:2]
            if stream not in hosts:
                continue
            source, tag = stream
            archive = str(batch[4]).replace('\\', '/')
            self.files += 1
            try:
                with closing(snapshot._events(batch, hosts[stream], with_fields=self._predicate.active,
                                              with_duration=True, with_request_size=True)) as events:
                    for event in events:
                        if event is None:
                            yield None
                            continue
                        self.records_parsed += 1
                        if event.request_id:
                            identity = (tag, event.request_id)
                            if identity in seen:
                                continue
                            seen.add(identity)
                        if event.uid in snapshot._excluded:
                            continue
                        index = event.uid[3]
                        if self._predicate.active and not self._predicate.matches({
                            'Source': source, 'Node/feed': tag, 'Archive': archive,
                            'Archive record': index + 1, 'Fields': event.fields,
                        }):
                            continue
                        host = event.host
                        key = ('merged', 'all', host) if self.base is not None else (source, tag, host)
                        counts = totals[key]
                        counts[0] += 1
                        counts[1] += event.size + (event.request_bytes or 0)
                        counts[2] += event.status // 100 == 4
                        counts[3] += event.status // 100 == 5
                        counts[4] += event.request_bytes is not None
                        counts[5] += event.error
                        if source in ('teo', 'qcloud'):
                            counts[6] += event.cache_hit
                            counts[7] += 1
                        path = event.uri.split('?', 1)[0].split('#', 1)[0] or '-'
                        reference = (source, tag, archive, index)
                        row = (event.stamp, event.status, event.size, str(event.method), path, source, tag,
                               event.cache, event.elapsed_ms, event.request_bytes, reference)
                        details[key].append((row, event.error, event.timed_out))
            except FilterError:
                raise
            except (OSError, EOFError, ValueError, zlib.error) as exc:
                self.failures += 1
                raise FilterError(f'Cannot read {source}/{tag} archive {archive}: {exc}') from exc
            yield None

        self._details = details
        self.rows = [(*key, *counts[:5]) for key, counts in totals.items()]
        self.rows.sort(key=lambda row: (-row[3], *row[:3]))
        self.error_counts = {key: counts[5] for key, counts in totals.items()}
        self.cache_counts = {key: tuple(counts[6:]) for key, counts in totals.items()}
        self.merged = snapshot.merged if self.base is not None else 0
        self.done = True

    def details(self, host, source, tag, errors=False, error_only=False, *, with_timeout=False):
        for index, (row, is_error, timed_out) in enumerate(self._details.get((source, tag, host), ())):
            if index % 256 == 0:
                yield None
            if (not errors or row[1] // 100 == 5) and (not error_only or is_error):
                yield (*row, timed_out) if with_timeout else row
