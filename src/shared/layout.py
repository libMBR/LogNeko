"""Date-partitioned raw archive paths and a restartable layout migration."""

import gzip
import hashlib
import os
import re
import stat
import zlib
from dataclasses import dataclass
from datetime import date
from pathlib import Path


_COMPONENT = re.compile(r'[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*')


def _component(value):
    if not isinstance(value, str) or not _COMPONENT.fullmatch(value):
        raise ValueError('Invalid archive path component')
    return value


def _date_parts(day):
    if not isinstance(day, str) or len(day) != 10 or date.fromisoformat(day).isoformat() != day:
        raise ValueError('Archive date must be YYYY-MM-DD')
    return day.split('-')


def raw_batch_path(source, tag, stored_day, digest):
    day = _date_parts(stored_day)
    if source == 'teo':
        return Path('raw', 'teo', '_pending', _component(tag), f'{_component(digest)}.gz')
    return Path('raw', _component(source), _component(tag), *day, f'{_component(digest)}.gz')


def edge_segment_path(tag, event_day, stored_day, digest, *, codec='gz'):
    if codec not in ('gz', 'zst'):
        raise ValueError('Invalid EdgeOne archive codec')
    _date_parts(stored_day)
    return Path('raw', 'teo', _component(tag), 'daily', *_date_parts(event_day),
                f'{stored_day}--{_component(digest)}.jsonl.{codec}')


def _edge_codec(relative):
    if relative.endswith('.jsonl.zst'):
        return 'zst'
    if relative.endswith('.gz'):
        return 'gz'
    raise ValueError('Invalid EdgeOne archive extension')


def unclassified_path(tag, stored_day, digest):
    _date_parts(stored_day)
    return Path('raw', 'teo', 'unclassified', _component(tag), f'{_component(digest)}.gz')


def _safe_archive(state, relative):
    if not isinstance(relative, str):
        raise ValueError('Archive path must be text')
    parts = relative.split('/')
    if (len(parts) < 2 or parts[0] != 'raw'
            or any(not _COMPONENT.fullmatch(part) for part in parts[1:])):
        raise ValueError('Archive path must be relative to raw/')
    path = state
    for part in parts[:-1]:
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            return state.joinpath(*parts), False
        if not stat.S_ISDIR(info.st_mode) or _reparse_point(info):
            raise ValueError('Archive parent is not a real directory')
    path /= parts[-1]
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path, False
    if not stat.S_ISREG(info.st_mode) or _reparse_point(info):
        raise ValueError('Archive path is not a regular file')
    return path, True


def _reparse_point(info):
    return getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _verify(db, state, relative, size, compressed_hash, raw_hash, codec):
    if codec == 'zst':
        from shared.storage import read_archive

        if size is None or compressed_hash is None:
            raise ValueError('Missing compressed archive size or SHA-256')
        read_archive(state, relative, raw_hash=raw_hash, compressed_hash=compressed_hash,
                     compressed_size=size, db=db)
        return
    with (state / relative).open('rb') as stream:
        if (os.fstat(stream.fileno()).st_size != size
                or hashlib.file_digest(stream, 'sha256').hexdigest() != compressed_hash):
            raise ValueError('Compressed archive size or SHA-256 mismatch')
        stream.seek(0)
        with gzip.GzipFile(fileobj=stream) as raw:
            if hashlib.file_digest(raw, 'sha256').hexdigest() != raw_hash:
                raise ValueError('Uncompressed archive SHA-256 mismatch')


@dataclass(frozen=True)
class _Move:
    table: str
    source: str
    tag: str
    digest: str
    old: str
    new: str
    target_exists: bool


def _locations(db):
    return db.execute('''
        SELECT 'batch',source,tag,hash,stored_day,NULL,path,compressed_hash,bytes,
            source='teo' AND EXISTS (SELECT 1 FROM edge_packed p WHERE p.tag=b.tag AND p.hash=b.hash)
        FROM batch b WHERE path IS NOT NULL
        UNION ALL
        SELECT 'edge_segment','teo',tag,hash,stored_day,day,path,compressed_hash,bytes,0
        FROM edge_segment
    ''')


def _relocate(db, state, move, synced_dirs):
    from shared.archive import durable_dir, fsync_dir

    old, new = state / move.old, state / move.new
    if not move.target_exists:
        durable_dir(new.parent)
        # Record a cleanup intent before publishing the target name. A crash here
        # leaves the original index entry and file intact.
        with db:
            db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (move.new,))
        os.link(old, new)
    with new.open('rb') as stream:
        os.fsync(stream.fileno())
    parent = new.parent
    fsync_dir(parent)
    synced_dirs.add(parent)
    for parent in new.parent.parents:
        if parent in synced_dirs:
            break
        fsync_dir(parent)
        synced_dirs.add(parent)

    # Atomically install the durable target and make the old name collectible.
    db.execute('BEGIN IMMEDIATE')
    with db:
        if move.table == 'batch':
            db.execute('UPDATE batch SET path=? WHERE source=? AND tag=? AND hash=?',
                       (move.new, move.source, move.tag, move.digest))
            if move.source == 'nginx' and move.old.endswith('.log.zst'):
                db.execute('UPDATE nginx_frame SET path=? WHERE path=?', (move.new, move.old))
        else:
            db.execute('UPDATE edge_segment SET path=? WHERE tag=? AND hash=?',
                       (move.new, move.tag, move.digest))
        db.execute('DELETE FROM archive_gc WHERE path=?', (move.new,))
        db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (move.old,))


def migrate_layout(db, state, *, dry_run=False, include_segments=True, include_qcloud=True):
    """Relocate retained archives without changing their identities or bytes.

    Call with the collector lock held and no open write transaction. The report
    counts indexed files, unique old and new paths needing relocation, verified
    compressed bytes to relocate, and completed index moves. Already-canonical
    locations are not moved. Validation errors or dry-run leave files, GC and
    the database unchanged; I/O or database failures while applying the plan
    propagate and can be retried using the durable cleanup intents.
    """
    from shared.archive import archive_gc
    from shared.storage import is_packed, read_archive

    state = Path(state).resolve()
    report = dict(files=0, source_files=0, target_files=0, bytes=0, moved=0, missing=0, errors=0)
    sources, targets, moves = set(), set(), []

    def issue(kind, path, reason):
        report[kind] += 1
        if 'first_issue' not in report:
            report['first_issue'] = dict(path=path if isinstance(path, str) else None, reason=str(reason))

    for table, source, tag, digest, stored, event, old, compressed, size, packed in _locations(db):
        if (not include_segments and table == 'edge_segment') or (not include_qcloud and source == 'qcloud'):
            continue
        report['files'] += 1
        current = old
        try:
            if source == 'qcloud' and is_packed(db, old):
                read_archive(state, old, raw_hash=digest, db=db)
                continue
            _, present = _safe_archive(state, old)
            parts = old.split('/')
            codec = 'gz'
            if table == 'edge_segment':
                index = parts[2] if len(parts) == 8 and parts[:2] == ['raw', 'teo'] else tag
                codec = _edge_codec(old)
                target = edge_segment_path(index, event, stored, digest, codec=codec)
            elif source == 'nginx' and old.endswith('.log.zst'):
                from shared.nginx_frames import rotation_path, verified_rotation

                target = Path(rotation_path(tag, stored, digest))
                codec = 'nginx'
            elif source == 'qcloud' and len(parts) >= 5 and parts[:2] == ['raw', 'qcloud'] and parts[2].isascii() and parts[2].isdigit():
                target = Path(old)
            elif packed:
                target = unclassified_path(tag, stored, digest)
            else:
                target = raw_batch_path(source, tag, stored, digest)
            new = target.as_posix()
            if old != new:
                sources.add(old)
                targets.add(new)
            if not present:
                issue('missing', old, 'Missing indexed archive')
                continue
            if old == new:
                continue
            if codec == 'nginx':
                with verified_rotation(db, state, old, digest, compressed, size) as lines:
                    for _ in lines:
                        pass
            else:
                _verify(db, state, old, size, compressed, digest, codec)
            current = new
            target_path, target_exists = _safe_archive(state, new)
            if target_exists:
                if codec == 'nginx':
                    with target_path.open('rb') as stream:
                        if hashlib.file_digest(stream, 'sha256').hexdigest() != compressed:
                            raise ValueError('Nginx destination SHA-256 mismatch')
                else:
                    _verify(db, state, new, size, compressed, digest, codec)
            moves.append(_Move(table, source, tag, digest, old, new, target_exists))
            report['bytes'] += size
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            issue('errors', current, exc)

    # archive_gc is shared with compaction and prune. Check the pending cleanup
    # paths before allowing it to remove anything, including unrelated orphans.
    for relative, in db.execute('SELECT path FROM archive_gc'):
        try:
            _safe_archive(state, relative)
        except (OSError, ValueError) as exc:
            issue('errors', relative, exc)

    report['source_files'], report['target_files'] = len(sources), len(targets)
    if dry_run or report['missing'] or report['errors']:
        return report

    synced_dirs = {state.parent}
    for move in moves:
        _relocate(db, state, move, synced_dirs)
        report['moved'] += 1
    archive_gc(db, state)
    return report
