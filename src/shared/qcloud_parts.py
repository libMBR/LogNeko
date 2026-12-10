"""CST event-day partitions for Tencent CDN archives."""

import gzip
import hashlib
import io
import re
import zlib
from datetime import datetime
from pathlib import Path

from shared.cdn import CST, parse_line


_ACCOUNT = re.compile(r'[0-9]{1,20}', re.ASCII)
_DIGEST = re.compile(r'[a-f0-9]{64}', re.ASCII)
_TIMESTAMP = re.compile(rb'([0-9]{14})(?=[ \t\r\n]|$)', re.ASCII)


def _account(account_id):
    if not isinstance(account_id, str) or not _ACCOUNT.fullmatch(account_id):
        raise ValueError('Qcloud account ID must contain 1–20 ASCII digits')
    return account_id


def init_qcloud_parts(db):
    db.execute('''CREATE TABLE IF NOT EXISTS qcloud_part (
        tag TEXT, batch_hash TEXT, day TEXT, path TEXT, raw_hash TEXT,
        PRIMARY KEY (tag,batch_hash,day)
    ) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS qcloud_part_day ON qcloud_part(day)')
    db.execute('CREATE INDEX IF NOT EXISTS qcloud_part_path ON qcloud_part(path)')


def _line_day(line):
    row = parse_line(line)
    if row is not None:
        return row[0].astimezone(CST).date().isoformat()
    match = _TIMESTAMP.match(line)
    if match is None:
        return None
    stamp = match[1]
    try:
        when = datetime(int(stamp[:4]), int(stamp[4:6]), int(stamp[6:8]),
                        int(stamp[8:10]), int(stamp[10:12]), int(stamp[12:14]), tzinfo=CST)
    except ValueError:
        return None
    return when.date().isoformat()


def partition_qcloud(state, account_id, digest, raw, data, *, tag=''):
    """Plan paths and gzip children, preserving the supplied original gzip bytes.

    ``raw`` is the already verified uncompressed batch; ``data`` is its original
    gzip representation. ``state`` is accepted for the archive ingest interface;
    planning does not access the filesystem. Parts are (ISO day, relative path,
    compressed bytes). A fully dated single-day part shares the original file.
    """
    account_id = _account(account_id)
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError('Invalid Qcloud archive SHA-256')
    base = f'raw/qcloud/{account_id}'
    suffix = '--' + hashlib.sha256(tag.encode('utf-8')).hexdigest() if tag else ''
    days = {}
    undated = False
    for line in io.BytesIO(raw):
        day = _line_day(line)
        if day is None:
            undated = True
        else:
            days.setdefault(day, []).append(line)
    if len(days) == 1 and not undated:
        day = next(iter(days))
        path = f'{base}/{day.replace("-", "/")}/{digest}{suffix}.gz'
        return path, [(day, path, data)], data
    original = f'{base}/receipts/{digest}{suffix}.gz'
    parts = [(day, f'{base}/{day.replace("-", "/")}/{digest}{suffix}.gz',
              gzip.compress(b''.join(lines), mtime=0)) for day, lines in sorted(days.items())]
    return original, parts, data


def _read_original(state, relative, compressed_hash, digest, size):
    from shared.archive import MAX_LOG, unpack
    from shared.layout import _safe_archive

    path, present = _safe_archive(state, relative)
    if not present:
        raise FileNotFoundError('Missing indexed Qcloud archive')
    if not isinstance(size, int) or not 0 <= size <= MAX_LOG:
        raise ValueError('Compressed Qcloud archive exceeds limit')
    with path.open('rb') as stream:
        data = stream.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != compressed_hash:
        raise ValueError('Compressed Qcloud archive size or SHA-256 mismatch')
    raw = unpack(data)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('Uncompressed Qcloud archive SHA-256 mismatch')
    return raw, data


def migrate_qcloud(db, state, account_id, *, dry_run=False):
    """Repartition retained receipts under the collector lock, outside a transaction.

    Each batch is verified before staging files. Committed cleanup intents make
    interruptions before or after the index update safe to retry. Receipt tags,
    hashes, counters and stored days are preserved. Dry runs leave schema and
    files unchanged. Invalid batches are reported and remain at their old paths.
    """
    from shared.archive import _stage_edge_archive, archive_gc
    from shared.layout import _safe_archive
    from shared.storage import is_packed, read_archive

    _account(account_id)
    if db.in_transaction:
        raise ValueError('Qcloud migration requires no active transaction')
    state = Path(state).resolve()
    report = dict(files=0, moved=0, parts=0, bytes=0, missing=0, errors=0)
    if not dry_run:
        init_qcloud_parts(db)
    has_parts = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='qcloud_part'").fetchone()
    batches = db.execute('''SELECT tag,hash,path,compressed_hash,bytes FROM batch
        WHERE source='qcloud' AND path IS NOT NULL ORDER BY tag,hash''').fetchall()
    for tag, digest, old, compressed_hash, size in batches:
        report['files'] += 1
        if is_packed(db, old):
            try:
                read_archive(state, old, raw_hash=digest, db=db)
                report['parts'] += db.execute('SELECT count(*) FROM qcloud_part WHERE tag=? AND batch_hash=?',
                                              (tag, digest)).fetchone()[0]
            except (OSError, ValueError) as exc:
                report['errors'] += 1
                report.setdefault('first_issue', dict(path=old, reason=str(exc)))
            continue
        try:
            raw, data = _read_original(state, old, compressed_hash, digest, size)
            original, parts, original_data = partition_qcloud(state, account_id, digest, raw, data, tag=tag)
            targets = [(original, original_data, digest)]
            targets.extend((path, compressed, hashlib.sha256(gzip.decompress(compressed)).hexdigest())
                           for _, path, compressed in parts if path != original)
            hashes = {path: raw_hash for path, _, raw_hash in targets}
            expected = [(day, path, hashes[path]) for day, path, _ in parts]
            existing = (db.execute('SELECT day,path,raw_hash FROM qcloud_part WHERE tag=? AND batch_hash=? ORDER BY day',
                                   (tag, digest)).fetchall() if has_parts else [])
            for relative, compressed, _ in targets:
                path, present = _safe_archive(state, relative)
                if present and path.read_bytes() != compressed:
                    raise ValueError('Existing Qcloud archive bytes mismatch')
            for _, relative, _ in existing:
                _safe_archive(state, relative)
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            kind = 'missing' if isinstance(exc, FileNotFoundError) else 'errors'
            report[kind] += 1
            report.setdefault('first_issue', dict(path=old, reason=str(exc)))
            continue
        report['parts'] += len(parts)
        report['bytes'] += size
        if dry_run or (old == original and existing == expected):
            continue
        # Staging commits the cleanup intent before creating an unindexed file.
        for relative, compressed, raw_hash in targets:
            _stage_edge_archive(db, state, relative, compressed, raw_hash)
        with db:
            db.execute("UPDATE batch SET path=? WHERE source='qcloud' AND tag=? AND hash=?",
                       (original, tag, digest))
            db.execute('DELETE FROM qcloud_part WHERE tag=? AND batch_hash=?', (tag, digest))
            db.executemany('INSERT INTO qcloud_part (tag,batch_hash,day,path,raw_hash) VALUES (?,?,?,?,?)',
                           ((tag, digest, day, path, raw_hash) for day, path, raw_hash in expected))
            retained = {original, *(path for _, path, _ in expected)}
            retired = {old, *(path for _, path, _ in existing)} - retained
            db.executemany('INSERT OR IGNORE INTO archive_gc VALUES (?)', ((path,) for path in retired))
        report['moved'] += 1
    if not dry_run:
        archive_gc(db, state)
    return report
