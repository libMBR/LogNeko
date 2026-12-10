"""Pack retained Tencent CDN receipts into raw text blocks and logical spans."""

import hashlib
import re
from collections import OrderedDict
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from uuid import uuid4

from shared import storage
from shared.cdn import DOMAIN
from shared.qcloud_parts import _account, _line_day


_UNASSIGNED = '_unassigned'
_HOST = re.compile(rb'[^ \t\r\n]+[ \t]+[^ \t\r\n]+[ \t]+([a-zA-Z0-9_.-]{1,253})(?=[ \t\r\n]|$)')
_WINDOW_BYTES = 128 * 1024 ** 2
_BUFFER_BYTES = 16 * 1024 ** 2
_PLAN_TABLES = ('ref', 'block', 'span')


def _lines(raw):
    view = memoryview(raw)
    start = 0
    while start < len(raw):
        end = raw.find(b'\n', start) + 1 or len(raw)
        yield view[start:end]
        start = end


def _day(line):
    # Both the complete format and malformed-row fallback use this timestamp prefix.
    if len(line) == 14 or (len(line) > 14 and line[14] in b' \t\r\n'):
        return _line_day(line[:14])
    return None


def _host(line):
    match = _HOST.match(line)
    if match:
        host = match[1].decode('ascii')
        if DOMAIN.fullmatch(host):
            return host.lower().removesuffix('.')
    return _UNASSIGNED


def _part_digest(state, relative):
    digest = hashlib.sha256()
    size = 0
    with storage._open_legacy(state, relative) as stream:
        while chunk := stream.read(128 * 1024):
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def _verify(db, state, tag, digest, stored, relative, compressed_hash, size, limit, has_parts, indexed):
    if not isinstance(stored, str) or len(stored) != 10 or date.fromisoformat(stored).isoformat() != stored:
        raise ValueError('Invalid Qcloud receipt stored day')
    packed = indexed and storage._ref(db, relative) is not None
    if packed:
        raw = storage.read_archive(state, relative, digest, db=db)
    else:
        if not isinstance(compressed_hash, str) or not isinstance(size, int):
            raise ValueError('Missing Qcloud receipt gzip metadata')
        raw = storage._read_gzip(state, relative, compressed_hash, size)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError('Uncompressed archive SHA-256 mismatch')
    parts = {}
    if has_parts:
        parts = {day: (path, raw_hash) for day, path, raw_hash in db.execute('''
            SELECT day,path,raw_hash FROM qcloud_part WHERE tag=? AND batch_hash=?''', (tag, digest))}
    by_day = {day: hashlib.sha256() for day in parts}
    planned = {}
    records = 0
    for line in _lines(raw):
        records += 1
        if not packed and len(line) > limit:
            raise ValueError('Qcloud archive line exceeds block size')
        if parts and (day := _day(line)) in by_day:
            by_day[day].update(line)
    for day, (path, raw_hash) in parts.items():
        if by_day[day].hexdigest() != raw_hash or (path == relative and raw_hash != digest):
            raise ValueError('Qcloud partition does not match its receipt')
        if path == relative:
            continue
        if indexed and storage._ref(db, path) is not None:
            storage.read_archive(state, path, raw_hash, db=db)
        else:
            part_size, actual = _part_digest(state, path)
            if raw_hash != actual:
                raise ValueError('Qcloud partition SHA-256 mismatch')
            planned[day] = path, raw_hash, part_size
    return raw, planned, packed, records


@dataclass
class _Block:
    path: str
    raw: bytearray = field(default_factory=bytearray)
    records: int = 0


@contextmanager
def _plan_tables(db, query):
    try:
        with db:
            db.execute('CREATE TEMP TABLE logneko_qcloud_candidate AS ' + query)
            for table in _PLAN_TABLES:
                db.execute(f'CREATE TEMP TABLE logneko_qcloud_{table} AS SELECT * FROM qcloud_{table} WHERE 0')
        yield
    finally:
        db.rollback()
        with db:
            for table in (*_PLAN_TABLES, 'candidate'):
                db.execute(f'DROP TABLE IF EXISTS temp.logneko_qcloud_{table}')


class _Window:
    def __init__(self, db, state, account, block_bytes, compressor, report, dry_run):
        self.db = db
        self.state = state
        self.account = account
        self.block_bytes = block_bytes
        self.buffer_bytes = max(_BUFFER_BYTES, block_bytes)
        self.compressor = compressor
        self.report = report
        self.dry_run = dry_run
        self.blocks = OrderedDict()
        self.buffered = 0
        self.files = []
        self.compressed = 0
        self.spans = []
        self.raw_bytes = 0
        self.receipts = 0

    def _write_files(self):
        from shared.archive import save

        if not self.files:
            return
        with self.db:
            self.db.executemany('INSERT OR IGNORE INTO archive_gc VALUES (?)',
                                ((row[0],) for row, _ in self.files))
        for row, data in self.files:
            path = storage._safe_path(self.state, row[0])
            save(path, data)
            storage._read_block(self.state, row[0], *row[6:11], cache=False)
        self.files.clear()
        self.compressed = 0

    def _flush(self, key):
        block = self.blocks.pop(key)
        size = len(block.raw)
        self.buffered -= size
        compressed = self.compressor.compress(block.raw)
        self.report['blocks'] += 1
        self.report['bytes'] += len(compressed)
        if self.dry_run:
            return
        if len(self.files) >= 64 or self.compressed + len(compressed) > self.buffer_bytes:
            self._write_files()
        tag, stored, day, host = key
        row = (block.path, self.account, tag, host, day, stored, 'zstd', hashlib.sha256(compressed).hexdigest(),
               hashlib.sha256(block.raw).hexdigest(), len(compressed), size, block.records)
        self.db.execute('INSERT INTO temp.logneko_qcloud_block VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', row)
        self.files.append((row, compressed))
        self.compressed += len(compressed)

    def _append(self, group, line):
        block = self.blocks.get(group)
        if block is not None and len(block.raw) + len(line) > self.block_bytes:
            self._flush(group)
            block = None
        if block is not None:
            self.blocks.move_to_end(group)
        while (block is None and len(self.blocks) >= 512) or self.buffered + len(line) > self.buffer_bytes:
            oldest = next(iter(self.blocks))
            self._flush(oldest)
            if oldest == group:
                block = None
        if block is None:
            _, stored, day, host = group
            base = f'raw/qcloud/{self.account}/{host}/{day.replace("-", "/")}'
            block = _Block(f'{base}/{stored}--{uuid4().hex}.zst')
            self.blocks[group] = block
        offset = len(block.raw)
        block.raw.extend(line)
        block.records += 1
        self.buffered += len(line)
        return block.path, offset

    def _write_spans(self):
        if self.spans:
            self.db.executemany('INSERT INTO temp.logneko_qcloud_span VALUES (?,?,?,?,?)', self.spans)
            self.spans.clear()

    def _emit_span(self, row):
        self.spans.append(row)
        if len(self.spans) >= 1024:
            self._write_spans()

    def _reference(self, path, raw_hash, raw_size, tag, digest, stored):
        self.report['refs'] += 1
        if not self.dry_run:
            self.db.execute('INSERT INTO temp.logneko_qcloud_ref VALUES (?,?,?,?,?,?)',
                            (path, raw_hash, raw_size, tag, digest, stored))

    def add(self, tag, digest, stored, relative, gzip_size, verified):
        raw, parts, packed, records = verified
        self.receipts += 1
        self.raw_bytes += len(raw)
        self.report['batches'] += 1
        if not packed:
            self.report['gzip_bytes'] += gzip_size
            self.report['raw_bytes'] += len(raw)
            self.report['records'] += records
            self._reference(relative, digest, len(raw), tag, digest, stored)
        for path, raw_hash, size in parts.values():
            self._reference(path, raw_hash, size, tag, digest, stored)

        pending = {}

        def span(path, block, offset, length):
            if self.dry_run:
                return
            prev = pending.get(path)
            ordinal = 0
            if prev is not None:
                _, ordinal, old_block, old_offset, old_length = prev
                if block == old_block and offset == old_offset + old_length:
                    pending[path] = (path, ordinal, block, old_offset, old_length + length)
                    return
                self._emit_span(prev)
                ordinal += 1
            pending[path] = (path, ordinal, block, offset, length)

        if packed:
            self._reuse(relative, raw, parts, span)
        else:
            for line in _lines(raw):
                day = _day(line)
                block, offset = self._append((tag, stored, day or _UNASSIGNED, _host(line)), line)
                span(relative, block, offset, len(line))
                if day in parts:
                    span(parts[day][0], block, offset, len(line))
        for row in pending.values():
            self._emit_span(row)

    def _reuse(self, relative, raw, parts, span):
        remaining = 0
        spans = iter(storage._spans(self.db, relative, len(raw)))
        for line in _lines(raw):
            part = parts.get(_day(line))
            length = len(line)
            while length:
                if remaining == 0:
                    block, offset, remaining = next(spans)
                take = min(remaining, length)
                if part is not None:
                    span(part[0], block[0], offset, take)
                offset += take
                remaining -= take
                length -= take

    def commit(self):
        while self.blocks:
            self._flush(next(iter(self.blocks)))
        self.raw_bytes = self.receipts = 0
        if self.dry_run:
            return
        self._write_files()
        self._write_spans()
        with self.db:
            for table in ('block', 'ref', 'span'):
                self.db.execute(f'INSERT INTO qcloud_{table} SELECT * FROM temp.logneko_qcloud_{table}')
            self.db.execute('DELETE FROM archive_gc WHERE path IN (SELECT path FROM temp.logneko_qcloud_block)')
            self.db.execute('INSERT OR IGNORE INTO archive_gc SELECT path FROM temp.logneko_qcloud_ref')
            for table in _PLAN_TABLES:
                self.db.execute(f'DELETE FROM temp.logneko_qcloud_{table}')


def compact_qcloud(db, state, account_id, *, block_bytes=storage.DEFAULT_BLOCK_BYTES, level=9, dry_run=False):
    """Pack pending receipts under the collector lock, leaving receipt metadata unchanged."""
    import zstandard as zstd

    from shared.archive import archive_gc

    account = _account(account_id)
    if db.in_transaction:
        raise ValueError('Qcloud compaction requires no active transaction')
    if not isinstance(block_bytes, int) or not 0 < block_bytes <= storage.MAX_LOG:
        raise ValueError('Invalid Qcloud block size limit')
    state = Path(state).resolve()
    compressor = zstd.ZstdCompressor(level=level, write_checksum=True, write_content_size=True)
    indexed = storage._storage_present(db)
    has_parts = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='qcloud_part'").fetchone() is not None
    query = '''SELECT b.tag,b.hash,b.stored_day,b.path,b.compressed_hash,b.bytes FROM batch b
        WHERE b.source='qcloud' AND b.path IS NOT NULL'''
    if indexed:
        pending = 'NOT EXISTS (SELECT 1 FROM qcloud_ref r WHERE r.path=b.path)'
        if has_parts:
            pending += ''' OR EXISTS (SELECT 1 FROM qcloud_part p WHERE p.tag=b.tag AND p.batch_hash=b.hash
                AND NOT EXISTS (SELECT 1 FROM qcloud_ref r WHERE r.path=p.path))'''
        query += f' AND ({pending})'
    query += ' ORDER BY b.tag,b.stored_day,'
    if has_parts:
        query += '(SELECT MIN(p.day) FROM qcloud_part p WHERE p.tag=b.tag AND p.batch_hash=b.hash),'
    query += 'b.hash'
    report = dict(batches=0, refs=0, blocks=0, records=0, raw_bytes=0, gzip_bytes=0, bytes=0, missing=0, errors=0)
    window = _Window(db, state, account, block_bytes, compressor, report, dry_run)

    def pack(rows):
        for row in rows:
            tag, digest, stored, relative, compressed_hash, size = row
            try:
                checked = _verify(db, state, tag, digest, stored, relative, compressed_hash, size,
                                  block_bytes, has_parts, indexed)
            except (ValueError, OSError) as exc:
                report['missing' if isinstance(exc, FileNotFoundError) else 'errors'] += 1
                report.setdefault('first_issue', dict(path=relative, reason=str(exc)))
                continue
            if window.raw_bytes + len(checked[0]) > _WINDOW_BYTES or window.receipts >= 4096:
                window.commit()
                if not dry_run:
                    archive_gc(db, state)
            window.add(tag, digest, stored, relative, size, checked)
        if window.receipts:
            window.commit()

    if dry_run:
        pack(db.execute(query))
    else:
        if not indexed:
            storage.init_storage(db)
        archive_gc(db, state)
        with _plan_tables(db, query):
            with closing(db.execute('SELECT * FROM temp.logneko_qcloud_candidate ORDER BY rowid')) as rows:
                pack(rows)
        archive_gc(db, state)
    return report


def prune_storage(db):
    """Retire references and blocks no longer linked from a retained receipt or partition."""
    if not storage._storage_present(db):
        return
    orphan = "NOT EXISTS (SELECT 1 FROM batch b WHERE b.source='qcloud' AND b.path=qcloud_ref.path)"
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='qcloud_part'").fetchone():
        orphan += ''' AND NOT EXISTS (SELECT 1 FROM qcloud_part p JOIN batch b
            ON b.source='qcloud' AND b.tag=p.tag AND b.hash=p.batch_hash
            WHERE p.path=qcloud_ref.path AND b.path IS NOT NULL)'''
    with storage._savepoint(db, 'logneko_storage_prune'):
        db.execute(f'DELETE FROM qcloud_span WHERE ref_path IN (SELECT path FROM qcloud_ref WHERE {orphan})')
        db.execute(f'DELETE FROM qcloud_ref WHERE {orphan}')
        unused = 'NOT EXISTS (SELECT 1 FROM qcloud_span s WHERE s.block_path=qcloud_block.path)'
        db.execute(f'INSERT OR IGNORE INTO archive_gc SELECT path FROM qcloud_block WHERE {unused}')
        db.execute(f'DELETE FROM qcloud_block WHERE {unused}')
