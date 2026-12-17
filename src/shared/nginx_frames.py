"""Pack a rotated Nginx log as indexed, independently verifiable Zstandard frames."""

import gzip
import hashlib
import os
import tempfile
import zlib
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path

from shared.layout import _safe_archive, raw_batch_path
from shared.storage import MAX_LOG, _open_nginx

FRAME_BYTES = 16 * 1024 ** 2


def init_frames(db):
    db.execute('''CREATE TABLE IF NOT EXISTS nginx_frame (
        path TEXT, ordinal INTEGER, offset INTEGER, bytes INTEGER, raw_bytes INTEGER,
        first_record INTEGER, records INTEGER, compressed_hash TEXT, raw_hash TEXT,
        PRIMARY KEY (path, ordinal)
    ) WITHOUT ROWID''')


def rotation_path(tag, stored, digest):
    return raw_batch_path('nginx', tag, stored, digest).with_suffix('.log.zst').as_posix()


def _chunks(stream):
    chunk = bytearray()
    while line := stream.readline(MAX_LOG + 1):
        if len(line) > MAX_LOG:
            raise ValueError('Nginx record exceeds size limit')
        if chunk and len(chunk) + len(line) > FRAME_BYTES:
            yield chunk
            chunk.clear()
        chunk.extend(line)
    if chunk:
        yield chunk


@dataclass
class Rotation:
    digest: str
    compressed_hash: str
    size: int
    records: int
    frames: list
    staged: Path | None

    def publish(self, db, state, relative):
        """Publish durable bytes under the collector lock before committing the index."""
        from shared.archive import durable_dir, fsync_dir

        target, exists = _safe_archive(state, relative)
        if exists:
            with target.open('rb') as stream:
                os.fsync(stream.fileno())
            _check_file(target, self.size, self.compressed_hash)
        else:
            durable_dir(target.parent)
            with db:
                db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (relative,))
            os.link(self.staged, target)
        fsync_dir(target.parent)

    def index(self, db, relative):
        db.executemany('INSERT INTO nginx_frame VALUES (?,?,?,?,?,?,?,?,?)',
                       ((relative, *frame) for frame in self.frames))
        db.execute('DELETE FROM archive_gc WHERE path=?', (relative,))


def pack_rotation(encoded, staged=None):
    import zstandard as zstd

    compressor = zstd.ZstdCompressor(level=9, write_checksum=True, write_content_size=True)
    raw_hash, compressed_hash = hashlib.sha256(), hashlib.sha256()
    frames = []
    size = records = 0
    with gzip.GzipFile(fileobj=encoded, mode='rb') as stream:
        for raw in _chunks(stream):
            block = compressor.compress(raw)
            count = raw.count(b'\n') + int(not raw.endswith(b'\n'))
            frames.append((len(frames), size, len(block), len(raw), records, count,
                           hashlib.sha256(block).hexdigest(), hashlib.sha256(raw).hexdigest()))
            raw_hash.update(raw)
            compressed_hash.update(block)
            if staged is not None:
                staged.write(block)
            size += len(block)
            records += count
    if staged is not None:
        staged.flush()
        os.fsync(staged.fileno())
    return Rotation(raw_hash.hexdigest(), compressed_hash.hexdigest(), size, records, frames,
                    Path(staged.name) if staged is not None else None)


def _check_file(path, size, digest):
    with path.open('rb') as stream:
        if os.fstat(stream.fileno()).st_size != size or hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
            raise ValueError('Nginx compressed size or SHA-256 mismatch')


@contextmanager
def verified_rotation(db, state, relative, digest, compressed, size):
    """Verify the batch hashes while consuming the indexed frames in order."""
    check = hashlib.sha256()
    with _open_nginx(state, relative, db, digest, check, size) as stream:
        yield stream
    if check.hexdigest() != compressed:
        raise ValueError('Nginx compressed SHA-256 mismatch')


def compact_nginx(db, state, *, dry_run=False):
    """Validate all retained rotations, then switch their locators in one transaction."""
    from shared.archive import archive_gc

    report = dict(batches=0, frames=0, records=0, gzip_bytes=0, bytes=0, missing=0, errors=0)
    planned = []
    rows = db.execute('''SELECT tag,hash,stored_day,path,compressed_hash,bytes,rows+invalid
        FROM batch WHERE source='nginx' AND path IS NOT NULL ORDER BY tag,stored_day,hash''')
    with nullcontext() if dry_run else tempfile.TemporaryDirectory(dir=state) as scratch:
        for tag, digest, stored, relative, compressed, size, records in rows:
            try:
                old, _ = _safe_archive(state, relative)
                if relative.endswith('.log.zst'):
                    with verified_rotation(db, state, relative, digest, compressed, size) as lines:
                        if sum(1 for _ in lines) != records:
                            raise ValueError('Nginx record count mismatch')
                    continue
                if not relative.startswith('raw/nginx/') or not relative.endswith('.gz'):
                    raise ValueError('Unexpected Nginx archive path')
                _check_file(old, size, compressed)
                target = rotation_path(tag, stored, digest)
                path, exists = _safe_archive(state, target)
                with old.open('rb') as source:
                    if dry_run:
                        rotation = pack_rotation(source)
                    else:
                        with tempfile.NamedTemporaryFile(dir=scratch, delete=False) as temp:
                            rotation = pack_rotation(source, temp)
                if rotation.digest != digest or rotation.records != records:
                    raise ValueError('Nginx raw SHA-256 or record count mismatch')
                if exists:
                    _check_file(path, rotation.size, rotation.compressed_hash)
                planned.append((tag, relative, target, rotation))
                report['batches'] += 1
                report['frames'] += len(rotation.frames)
                report['records'] += records
                report['gzip_bytes'] += size
                report['bytes'] += rotation.size
            except (OSError, EOFError, ValueError, zlib.error) as exc:
                report['missing' if isinstance(exc, FileNotFoundError) else 'errors'] += 1
                report.setdefault('first_issue', dict(path=relative, reason=str(exc)))
        if dry_run or report['missing'] or report['errors']:
            return report
        for relative, in db.execute('SELECT path FROM archive_gc'):
            _safe_archive(state, relative)
        for _, _, target, rotation in planned:
            rotation.publish(db, state, target)
        db.execute('BEGIN IMMEDIATE')
        with db:
            init_frames(db)
            for tag, old, target, rotation in planned:
                updated = db.execute('''UPDATE batch SET path=?,compressed_hash=?,bytes=?
                    WHERE source='nginx' AND tag=? AND hash=? AND path=?''',
                    (target, rotation.compressed_hash, rotation.size, tag, rotation.digest, old))
                if updated.rowcount != 1:
                    raise ValueError('Nginx batch changed during compaction')
                rotation.index(db, target)
                # Read back the staged frames and new index before retiring the gzip.
                with verified_rotation(db, state, target, rotation.digest, rotation.compressed_hash,
                                       rotation.size) as stream:
                    while stream.read(1024 * 1024):
                        pass
                db.execute('INSERT OR IGNORE INTO archive_gc VALUES (?)', (old,))
        archive_gc(db, state)
    return report
