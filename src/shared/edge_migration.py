"""Repartition retained EdgeOne day segments by registrable domain."""

import gzip
import hashlib
import io
import os
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from shared.domains import archive_domain
from shared.layout import _Move, _edge_codec, _relocate, _safe_archive, edge_segment_path
from shared.storage import MAX_LOG, _decompress_zstd, _zstd_bound


@dataclass(frozen=True)
class _Segment:
    tag: str
    digest: str
    day: str
    stored: str
    path: str
    compressed: str
    size: int
    raw_size: int
    records: int


@dataclass
class _BatchProof:
    remaining: int
    limit: int
    pages: dict = field(default_factory=dict)

    def mark(self, index):
        if index >= self.limit or not self.remaining:
            raise ValueError('Invalid EdgeOne record index or packed record count')
        byte, bit = divmod(index, 8)
        page, offset = divmod(byte, 512)
        marks = self.pages.get(page)
        if marks is None:
            marks = self.pages[page] = bytearray(min(512, (self.limit + 7) // 8 - page * 512))
        mask = 1 << bit
        if marks[offset] & mask:
            raise ValueError('Repeated EdgeOne record index')
        marks[offset] |= mask
        self.remaining -= 1


@dataclass
class _Group:
    digest: object = field(default_factory=hashlib.sha256)
    members: set = field(default_factory=set)
    size: int = 0
    records: int = 0
    raw: bytearray | None = None


def _members(db, segment, proofs):
    members = {}
    for digest, receipt, count, unclassified in db.execute('''
        SELECT m.batch_hash,b.stored_day,p.records,p.unclassified
        FROM edge_member m
        LEFT JOIN batch b ON b.source='teo' AND b.tag=m.tag AND b.hash=m.batch_hash
        LEFT JOIN edge_packed p ON p.tag=m.tag AND p.hash=m.batch_hash
        WHERE m.tag=? AND m.segment_hash=?''', (segment.tag, segment.digest)):
        if (receipt != segment.stored or type(count) is not int or type(unclassified) is not int
                or count <= 0 or unclassified < 0 or count + unclassified > MAX_LOG):
            raise ValueError('Invalid EdgeOne batch provenance')
        key = segment.tag, digest
        proof = proofs.get(key)
        if proof is None:
            proof = proofs[key] = _BatchProof(count, count + unclassified)
        members[digest] = proof
    return members


def _groups(db, state, segment, members=None, *, materialize=False):
    from shared.archive import CST, _edge_archive_envelopes, _recount_raw

    day = date.fromisoformat(segment.day)
    if segment.size is None or segment.compressed is None:
        raise ValueError('Missing compressed archive size or SHA-256')
    raw = _recount_raw(state, segment.path, segment.compressed, segment.digest, segment.size, db=db)
    if len(raw) != segment.raw_size or type(segment.records) is not int or not 0 < segment.records <= len(raw):
        raise ValueError('Invalid EdgeOne raw size or record count')
    groups, seen = {}, set()
    count = 0
    for line in io.BytesIO(raw):
        if not line.lstrip().startswith(b'{'):
            raise ValueError('Invalid EdgeOne day archive record')
        envelope = next(_edge_archive_envelopes(line))
        batch_hash = envelope['batch_hash']
        if members is not None:
            proof = members.get(batch_hash)
            if proof is None:
                raise ValueError('Invalid EdgeOne batch membership')
            proof.mark(envelope['record_index'])
            seen.add(batch_hash)
        record = envelope['record']
        stamp = datetime.fromisoformat(record.get('RequestTime'))
        if stamp.utcoffset() is None or stamp.astimezone(CST).date() != day:
            raise ValueError(f'EdgeOne RequestTime does not match the CST day {segment.day}')
        domain = archive_domain(record.get('RequestHost'))
        group = groups.get(domain)
        if group is None:
            group = groups[domain] = _Group(raw=bytearray() if materialize else None)
        group.digest.update(line)
        group.members.add(batch_hash)
        group.size += len(line)
        group.records += 1
        if group.raw is not None:
            group.raw.extend(line)
        count += 1
    if count != segment.records or (members is not None and seen != members.keys()):
        raise ValueError('Invalid EdgeOne record count or batch membership')
    return groups


def _compressed_limit(codec):
    return _zstd_bound(MAX_LOG) if codec == 'zst' else MAX_LOG


def _read_split_target(path, digest, *, sync=False):
    from shared.archive import unpack

    codec = _edge_codec(path.name)
    decode = _decompress_zstd if codec == 'zst' else unpack
    with path.open('rb') as stream:
        size = os.fstat(stream.fileno()).st_size
        if not 0 <= size <= _compressed_limit(codec):
            raise ValueError('Compressed archive exceeds limit')
        data = stream.read(size + 1)
        if len(data) != size or hashlib.sha256(decode(data)).hexdigest() != digest:
            raise ValueError('Existing EdgeOne archive content mismatch')
        if sync:
            os.fsync(stream.fileno())
    return data


def _split(db, state, segment, codec, compressor, synced_dirs):
    from shared.archive import _stage_edge_archive, fsync_dir

    segments, members = [], []
    for domain, group in _groups(db, state, segment, materialize=True).items():
        digest = group.digest.hexdigest()
        path = edge_segment_path(domain, segment.day, segment.stored, digest, codec=codec).as_posix()
        target, present = _safe_archive(state, path)
        if present:
            data = _read_split_target(target, digest, sync=True)
            for parent in target.parents:
                if parent in synced_dirs:
                    break
                fsync_dir(parent)
                synced_dirs.add(parent)
        else:
            data = (compressor.compress(group.raw) if codec == 'zst'
                    else gzip.compress(group.raw, compresslevel=6, mtime=0))
            if len(data) > _compressed_limit(codec):
                raise ValueError('Compressed archive exceeds limit')
            data = _stage_edge_archive(db, state, path, data, digest)
        segments.append((segment.tag, digest, segment.day, segment.stored, path,
                         hashlib.sha256(data).hexdigest(), len(data), group.size, group.records))
        members.extend((segment.tag, batch_hash, digest) for batch_hash in group.members)
    db.execute('BEGIN IMMEDIATE')
    with db:
        key = segment.tag, segment.digest
        db.execute('DELETE FROM edge_member WHERE tag=? AND segment_hash=?', key)
        db.execute('DELETE FROM edge_segment WHERE tag=? AND hash=?', key)
        db.executemany('INSERT INTO edge_segment VALUES (?,?,?,?,?,?,?,?,?)', segments)
        db.executemany('INSERT INTO edge_member VALUES (?,?,?)', members)
        db.executemany('DELETE FROM archive_gc WHERE path=?', ((row[4],) for row in segments))
        db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (segment.path,))


def migrate_edge_segments(db, state, *, dry_run=False):
    """Validate retained day segments, then move or split them under the collector lock.

    ``files`` and ``records`` count inspected parent segments and verified records;
    ``source_files``, ``target_files``, and ``split`` describe the plan. ``moved``
    counts committed parent segments. Validation errors leave all files and rows
    unchanged. Packed original batch locators are handled by the layout migration.
    """
    from shared.archive import HASH, _edge_compressor, _recount_raw, archive_gc

    state = Path(state).resolve()
    report = dict(files=0, source_files=0, target_files=0, bytes=0, moved=0, missing=0, errors=0,
                  split=0, records=0)
    proofs, exact_targets = {}, {}
    sources, targets, existing, verified_splits = set(), set(), set(), set()
    moves, splits = [], []

    def issue(kind, path, reason):
        report[kind] += 1
        if 'first_issue' not in report:
            report['first_issue'] = dict(path=path if isinstance(path, str) else None, reason=str(reason))

    for row in db.execute('''SELECT tag,hash,day,stored_day,path,compressed_hash,bytes,raw_bytes,records
                             FROM edge_segment ORDER BY tag,hash'''):
        segment = _Segment(*row)
        report['files'] += 1
        current = segment.path
        try:
            path, present = _safe_archive(state, current)
            codec = _edge_codec(current)
            expected_name = edge_segment_path('unclassified', segment.day, segment.stored, segment.digest,
                                              codec=codec).name
            if not HASH.fullmatch(segment.digest) or path.name != expected_name:
                raise ValueError('Invalid EdgeOne day archive name')
            if not present:
                issue('missing', current, 'Missing indexed EdgeOne archive')
                continue
            groups = _groups(db, state, segment, _members(db, segment, proofs))
            report['records'] += segment.records
            whole = len(groups) == 1
            planned = []
            for domain, group in groups.items():
                digest = segment.digest if whole else group.digest.hexdigest()
                current = edge_segment_path(domain, segment.day, segment.stored, digest, codec=codec).as_posix()
                target, target_exists = _safe_archive(state, current)
                if whole:
                    encoding = (segment.compressed, segment.size)
                    if exact_targets.setdefault(current, encoding) != encoding:
                        raise ValueError('Conflicting compressed EdgeOne archives for one domain path')
                    if current != segment.path and target_exists:
                        _recount_raw(state, current, segment.compressed, digest, segment.size, db=db)
                elif target_exists and current not in verified_splits:
                    _read_split_target(target, digest)
                    verified_splits.add(current)
                if target_exists:
                    existing.add(current)
                if current != segment.path:
                    planned.append(current)
            if planned:
                sources.add(segment.path)
                targets.update(planned)
                report['bytes'] += segment.size
                if whole:
                    moves.append((segment, planned[0]))
                else:
                    splits.append((segment, codec))
        except (EOFError, OSError, OverflowError, RecursionError, TypeError, ValueError, zlib.error) as exc:
            issue('errors', current, exc)

    if not report['missing'] and not report['errors']:
        if any(proof.remaining for proof in proofs.values()):
            issue('errors', None, 'EdgeOne day archives do not match packed record totals')
        orphan = db.execute('''SELECT 1 FROM edge_member m LEFT JOIN edge_segment s
            ON s.tag=m.tag AND s.hash=m.segment_hash WHERE s.hash IS NULL LIMIT 1''').fetchone()
        if orphan:
            issue('errors', None, 'EdgeOne batch membership has no indexed day archive')
    for relative, in db.execute('SELECT path FROM archive_gc'):
        try:
            _safe_archive(state, relative)
        except (OSError, ValueError) as exc:
            issue('errors', relative, exc)

    report.update(source_files=len(sources), target_files=len(targets), split=len(splits))
    if dry_run or report['missing'] or report['errors']:
        return report

    # Place exact copies first so a split from another feed can reuse their encoding.
    synced_dirs = {state.parent}
    for segment, target in moves:
        _relocate(db, state, _Move('edge_segment', 'teo', segment.tag, segment.digest, segment.path,
                                   target, target in existing), synced_dirs)
        existing.add(target)
        report['moved'] += 1
    compressor = None
    for segment, codec in splits:
        if codec == 'zst' and compressor is None:
            compressor = _edge_compressor()
        _split(db, state, segment, codec, compressor, synced_dirs)
        report['moved'] += 1
    archive_gc(db, state)
    return report
