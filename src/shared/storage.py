"""Read logical archive paths backed by gzip files, Zstandard segments or indexed spans."""

import gzip
import hashlib
import io
import os
import re
import sqlite3
import stat
import zlib
from bisect import bisect_right
from collections import OrderedDict
from contextlib import closing, contextmanager
from dataclasses import dataclass
from functools import lru_cache
from operator import attrgetter
from pathlib import Path, PurePath
from threading import Lock


MAX_LOG = 128 * 1024 ** 2
DEFAULT_BLOCK_BYTES = 4 * 1024 ** 2
_TABLES = {'qcloud_ref', 'qcloud_span', 'qcloud_block'}
_CACHE_BYTES = 16 * 1024 ** 2
_frame_cache = OrderedDict()
_frame_cache_bytes = 0
_frame_cache_lock = Lock()


@contextmanager
def _savepoint(db, name):
    db.execute(f'SAVEPOINT {name}')
    try:
        yield
    except BaseException:
        db.execute(f'ROLLBACK TO {name}')
        raise
    finally:
        db.execute(f'RELEASE {name}')


def init_storage(db):
    from shared.nginx_frames import init_frames

    with _savepoint(db, 'logneko_storage_schema'):
        db.execute('''CREATE TABLE IF NOT EXISTS qcloud_ref (
            path TEXT PRIMARY KEY, raw_hash TEXT NOT NULL, raw_bytes INTEGER NOT NULL,
            tag TEXT NOT NULL, batch_hash TEXT NOT NULL, stored_day TEXT NOT NULL
        ) WITHOUT ROWID''')
        db.execute('''CREATE TABLE IF NOT EXISTS qcloud_block (
            path TEXT PRIMARY KEY, account TEXT NOT NULL, tag TEXT NOT NULL, host TEXT NOT NULL,
            day TEXT NOT NULL, stored_day TEXT NOT NULL, codec TEXT NOT NULL,
            compressed_hash TEXT NOT NULL, raw_hash TEXT NOT NULL, bytes INTEGER NOT NULL,
            raw_bytes INTEGER NOT NULL, records INTEGER NOT NULL
        ) WITHOUT ROWID''')
        db.execute('''CREATE TABLE IF NOT EXISTS qcloud_span (
            ref_path TEXT REFERENCES qcloud_ref(path), ordinal INTEGER,
            block_path TEXT NOT NULL REFERENCES qcloud_block(path), offset INTEGER NOT NULL,
            length INTEGER NOT NULL, PRIMARY KEY (ref_path, ordinal)
        ) WITHOUT ROWID''')
        db.execute('CREATE INDEX IF NOT EXISTS qcloud_span_block ON qcloud_span(block_path)')
        init_frames(db)


def _storage_present(db):
    present = {row[0] for row in db.execute('''SELECT name FROM sqlite_master WHERE type='table'
        AND name IN ('qcloud_ref','qcloud_span','qcloud_block')''')}
    if present and present != _TABLES:
        raise ValueError('Incomplete Qcloud archive index')
    return bool(present)


def is_packed(db, path):
    return _storage_present(db) and db.execute('SELECT 1 FROM qcloud_ref WHERE path=?',
                                               (_relative(path),)).fetchone() is not None


def _relative(relative):
    if isinstance(relative, PurePath):
        relative = relative.as_posix()
    if (not isinstance(relative, str) or any(char in relative for char in '\\:\0')
            or any(not part or part.endswith(('.', ' ')) for part in relative.split('/'))):
        raise ValueError('Invalid relative archive path')
    return relative


def _safe_path(state, relative):
    parts = _relative(relative).split('/')
    path = state
    for i, part in enumerate(parts):
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            return path.joinpath(*parts[i + 1:])
        test = stat.S_ISREG if i == len(parts) - 1 else stat.S_ISDIR
        if not test(info.st_mode) or (getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError('Archive path must use real directories and a regular file')
    return path


@contextmanager
def _archive_index(state, db):
    try:
        if db is not None:
            with _savepoint(db, 'logneko_storage_read'):
                yield db
        else:
            path = _safe_path(state, 'traffic.sqlite3')
            if not path.exists():
                yield None
                return
            with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=60)) as reader:
                reader.execute('BEGIN')
                yield reader
    except sqlite3.DatabaseError as exc:
        raise ValueError('Cannot read archive index') from exc


def _zstd_bound(raw_size):
    return raw_size + raw_size // 256 + 1024


def _block_codec(codec, size, raw_size):
    if codec != 'zstd':
        raise ValueError('Unknown Qcloud archive codec')
    if (not isinstance(raw_size, int) or not 0 < raw_size <= MAX_LOG
            or not isinstance(size, int) or not 0 < size <= _zstd_bound(raw_size)):
        raise ValueError('Invalid Qcloud block size')


def _cache_frame(key, raw):
    global _frame_cache_bytes

    with _frame_cache_lock:
        existing = _frame_cache.pop(key, None)
        if existing is not None:
            _frame_cache_bytes -= len(existing)
        while _frame_cache and (_frame_cache_bytes + len(raw) > _CACHE_BYTES or len(_frame_cache) >= 64):
            _, old = _frame_cache.popitem(last=False)
            _frame_cache_bytes -= len(old)
        _frame_cache[key] = raw
        _frame_cache_bytes += len(raw)


def _decompress_zstd(data, expected_size=None):
    import zstandard as zstd

    name = 'Zstandard frame' if expected_size is not None else 'Zstandard archive'
    try:
        frame = zstd.get_frame_parameters(data)
        size = frame.content_size
        if (not 0 < size <= MAX_LOG or frame.window_size > size or not frame.has_checksum
                or (expected_size is not None and size != expected_size)):
            raise ValueError(f'Invalid {name} parameters')
        return zstd.ZstdDecompressor().decompress(data, max_output_size=size, allow_extra_data=False)
    except zstd.ZstdError as exc:
        raise ValueError(f'Invalid {name}') from exc


def _read_block(state, relative, codec, compressed_hash, raw_hash, size, raw_size, *, cache=True):
    _block_codec(codec, size, raw_size)
    path = _safe_path(state, relative)
    key = None
    with path.open('rb') as stream:
        info = os.fstat(stream.fileno())
        if info.st_size != size:
            raise ValueError('Qcloud block compressed size or SHA-256 mismatch')
        if cache and raw_size <= _CACHE_BYTES:
            key = (path, info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns,
                   size, raw_size, compressed_hash, raw_hash)
            with _frame_cache_lock:
                if (raw := _frame_cache.get(key)) is not None:
                    _frame_cache.move_to_end(key)
                    return raw
        data = stream.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != compressed_hash:
        raise ValueError('Qcloud block compressed size or SHA-256 mismatch')
    raw = _decompress_zstd(data, raw_size)
    if len(raw) != raw_size or hashlib.sha256(raw).hexdigest() != raw_hash:
        raise ValueError('Qcloud block raw size or SHA-256 mismatch')
    if key is not None:
        _cache_frame(key, raw)
    return raw


def _ref(db, relative):
    if db is not None and _storage_present(db):
        return db.execute('SELECT raw_hash,raw_bytes FROM qcloud_ref WHERE path=?', (relative,)).fetchone()
    return None


def _spans(db, relative, raw_size):
    if not isinstance(raw_size, int) or not 0 <= raw_size <= MAX_LOG:
        raise ValueError('Invalid logical Qcloud archive size')
    remaining = raw_size
    rows = db.execute('''SELECT s.ordinal,s.block_path,b.codec,b.compressed_hash,b.raw_hash,b.bytes,b.raw_bytes,
        s.offset,s.length FROM qcloud_span s LEFT JOIN qcloud_block b ON b.path=s.block_path
        WHERE s.ref_path=? ORDER BY s.ordinal''', (relative,))
    for ordinal, (actual, path, codec, digest, raw_hash, size, block_size, offset, length) in enumerate(rows):
        _block_codec(codec, size, block_size)
        if (actual != ordinal or not isinstance(offset, int) or not isinstance(length, int)
                or offset < 0 or not 0 < length <= remaining or offset + length > block_size):
            raise ValueError('Invalid Qcloud archive span')
        yield (path, codec, digest, raw_hash, size, block_size), offset, length
        remaining -= length
    if remaining:
        raise ValueError('Qcloud archive span sizes do not match logical size')


def _read_packed(db, state, relative, expected, size):
    @lru_cache(maxsize=4)
    def block(metadata):
        return _read_block(state, *metadata)

    with io.BytesIO() as stream:
        for metadata, offset, length in _spans(db, relative, size):
            raw_block = block(metadata) if metadata[-1] <= DEFAULT_BLOCK_BYTES else _read_block(state, *metadata)
            stream.write(memoryview(raw_block)[offset:offset + length])
        raw = stream.getvalue()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('Logical Qcloud archive SHA-256 mismatch')
    return raw


@dataclass(frozen=True, slots=True)
class _NginxFrame:
    offset: int
    size: int
    raw_offset: int
    raw_size: int
    first_record: int
    records: int
    compressed_hash: str
    raw_hash: str


def _nginx_index(db, relative, file_size):
    from shared.nginx_frames import FRAME_BYTES

    frames = []
    offset = raw_offset = first_record = 0
    rows = db.execute('''SELECT ordinal,offset,bytes,raw_bytes,first_record,records,compressed_hash,raw_hash
        FROM nginx_frame WHERE path=? ORDER BY ordinal''', (relative,)) if db is not None else ()
    for ordinal, start, size, raw_size, first, records, compressed_hash, raw_hash in rows:
        if (not all(isinstance(n, int) for n in (ordinal, start, size, raw_size, first, records))
                or ordinal != len(frames) or start != offset or first != first_record
                or not 0 < raw_size <= MAX_LOG or not 0 < size <= _zstd_bound(raw_size)
                or not 0 < records <= raw_size or (raw_size > FRAME_BYTES and records != 1)
                or not all(isinstance(h, str) and re.fullmatch('[0-9a-f]{64}', h)
                           for h in (compressed_hash, raw_hash))):
            raise ValueError('Invalid Nginx frame index')
        frames.append(_NginxFrame(offset, size, raw_offset, raw_size, first, records, compressed_hash, raw_hash))
        offset += size
        raw_offset += raw_size
        first_record += records
    if offset != file_size:
        raise ValueError('Nginx frame sizes do not match archive size')
    return frames


class _NginxRaw(io.RawIOBase):
    """Keep only the current decoded frame. Each read stops at its boundary."""

    def __init__(self, file, frames, digest, compressed):
        self._file = file
        self._frames = frames
        self._digest = digest
        self._compressed = compressed
        self._size = frames[-1].raw_offset + frames[-1].raw_size if frames else 0
        self._position = 0
        self._ordinal = -1
        self._data = None

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._position

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_CUR:
            offset += self._position
        elif whence == os.SEEK_END:
            offset += self._size
        elif whence != os.SEEK_SET:
            raise ValueError('Invalid archive seek origin')
        if offset < 0:
            raise ValueError('Negative archive offset')
        self._position = offset
        return offset

    def _load(self, ordinal):
        if ordinal == self._ordinal and self._data is not None:
            return self._data
        self._data = None
        frame = self._frames[ordinal]
        self._file.seek(frame.offset)
        data = self._file.read(frame.size)
        if len(data) != frame.size or hashlib.sha256(data).hexdigest() != frame.compressed_hash:
            raise ValueError('Nginx frame compressed size or SHA-256 mismatch')
        raw = _decompress_zstd(data, frame.raw_size)
        if len(raw) != frame.raw_size or hashlib.sha256(raw).hexdigest() != frame.raw_hash:
            raise ValueError('Nginx frame raw size or SHA-256 mismatch')
        last = ordinal == len(self._frames) - 1
        terminated = raw.endswith(b'\n')
        if (not last and not terminated) or raw.count(b'\n') + (not terminated) != frame.records:
            raise ValueError('Invalid Nginx frame record count or boundary')

        # A scan from frame zero can also verify the rotation's content address.
        if ordinal == 0:
            self._scan = hashlib.sha256()
        elif ordinal != self._ordinal + 1:
            self._scan = None
        if self._scan is not None:
            self._scan.update(raw)
            if last and self._scan.hexdigest() != self._digest:
                raise ValueError('Nginx archive SHA-256 mismatch')
        if self._compressed is not None:
            self._compressed.update(data)
        self._ordinal = ordinal
        self._data = raw
        return raw

    def readinto(self, buffer):
        if self._position >= self._size or not buffer:
            return 0
        ordinal = bisect_right(self._frames, self._position, key=attrgetter('raw_offset')) - 1
        raw = self._load(ordinal)
        start = self._position - self._frames[ordinal].raw_offset
        count = min(len(buffer), len(raw) - start)
        buffer[:count] = memoryview(raw)[start:start + count]
        self._position += count
        return count

    def record_offset(self, index):
        if not isinstance(index, int) or index < 0 or not self._frames:
            raise ValueError('Invalid Nginx record index')
        ordinal = bisect_right(self._frames, index, key=attrgetter('first_record')) - 1
        frame = self._frames[ordinal]
        if index >= frame.first_record + frame.records:
            raise ValueError('Nginx record is no longer available')
        raw = self._load(ordinal)
        start = 0
        for _ in range(index - frame.first_record):
            start = raw.index(b'\n', start) + 1
        return frame.raw_offset + start


class _NginxReader(io.BufferedReader):
    def seek_record(self, index):
        """Position at a zero-based record and return its uncompressed byte offset."""
        return self.seek(self.raw.record_offset(index))


@contextmanager
def _open_nginx(state, relative, db, raw_hash=None, compressed=None, compressed_size=None):
    path = _safe_path(state, relative)
    digest = path.name.removesuffix('.log.zst')
    if not re.fullmatch('[0-9a-f]{64}', digest) or (raw_hash is not None and raw_hash != digest):
        raise ValueError('Invalid Nginx archive SHA-256')
    with path.open('rb') as file:
        size = os.fstat(file.fileno()).st_size
        if compressed_size is not None and (not isinstance(compressed_size, int) or size != compressed_size):
            raise ValueError('Compressed archive size mismatch')
        with _archive_index(state, db) as index:
            frames = _nginx_index(index, relative, size)
        if not frames and digest != hashlib.sha256(b'').hexdigest():
            raise ValueError('Empty Nginx archive SHA-256 mismatch')
        with _NginxReader(_NginxRaw(file, frames, digest, compressed)) as stream:
            yield stream


class _BoundedGzip(gzip.GzipFile):
    @staticmethod
    def _invoke(operation, *args):
        try:
            return operation(*args)
        except (EOFError, zlib.error) as exc:
            raise ValueError('Invalid gzip archive') from exc

    def _bounded(self, operation, size):
        remaining = MAX_LOG - self.tell()
        size = remaining + 1 if size is None or size < 0 else min(size, remaining + 1)
        data = self._invoke(operation, size)
        if len(data) > remaining:
            raise ValueError('Uncompressed archive exceeds limit')
        return data

    def read(self, size=-1):
        return self._bounded(super().read, size)

    def read1(self, size=-1):
        return self._bounded(super().read1, io.DEFAULT_BUFFER_SIZE if size is None or size < 0 else size)

    def readline(self, size=-1):
        return self._bounded(super().readline, size)

    def peek(self, size=0):
        return self._bounded(super().peek, size)

    def tell(self):
        return super().seek(0, os.SEEK_CUR)

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_END:
            while self.read(128 * 1024):
                pass
        if whence in (os.SEEK_CUR, os.SEEK_END):
            offset += self.tell()
        elif whence != os.SEEK_SET:
            raise ValueError('Invalid archive seek origin')
        if offset > MAX_LOG:
            raise ValueError('Uncompressed archive exceeds limit')
        return self._invoke(super().seek, offset)


def _open_legacy(state, relative):
    return _BoundedGzip(filename=_safe_path(state, relative), mode='rb')


def _compressed_size(file, expected, limit):
    size = os.fstat(file.fileno()).st_size
    if size > limit or (expected is not None and (not isinstance(expected, int) or size != expected)):
        raise ValueError('Compressed archive size mismatch or exceeds limit')
    return size


def _read_zstd(state, relative, compressed_hash=None, compressed_size=None):
    with _safe_path(state, relative).open('rb') as file:
        size = _compressed_size(file, compressed_size, _zstd_bound(MAX_LOG))
        data = file.read(size + 1)
    if len(data) != size:
        raise ValueError('Compressed archive size mismatch or exceeds limit')
    if compressed_hash is not None and hashlib.sha256(data).hexdigest() != compressed_hash:
        raise ValueError('Compressed archive SHA-256 mismatch')
    return _decompress_zstd(data)


def _read_gzip(state, relative, compressed_hash=None, compressed_size=None):
    with _safe_path(state, relative).open('rb') as file:
        if compressed_size is not None or compressed_hash is not None:
            _compressed_size(file, compressed_size, MAX_LOG)
            if compressed_hash is not None:
                if hashlib.file_digest(file, 'sha256').hexdigest() != compressed_hash:
                    raise ValueError('Compressed archive SHA-256 mismatch')
                file.seek(0)
        with _BoundedGzip(fileobj=file, mode='rb') as stream:
            return stream.read()


def _resolve_archive(state, relative, db, packed, physical):
    if relative.endswith(('.jsonl.zst', '.log.zst')):
        return physical()
    with _archive_index(state, db) as index:
        if (ref := _ref(index, relative)) is not None:
            return packed(index, ref)
    try:
        return physical()
    except FileNotFoundError:
        # Compaction may have published the index and retired the gzip after lookup.
        if db is None or not db.in_transaction:
            with _archive_index(state, db) as index:
                if (ref := _ref(index, relative)) is not None:
                    return packed(index, ref)
        raise


def read_archive(state, relative, raw_hash=None, compressed_hash=None, compressed_size=None, *, db=None):
    """Read and verify a logical archive; compressed metadata applies only to physical files."""
    state = Path(state).resolve()
    relative = _relative(relative)

    def packed(index, ref):
        if raw_hash is not None and raw_hash != ref[0]:
            raise ValueError('Logical Qcloud archive SHA-256 mismatch')
        return _read_packed(index, state, relative, *ref)

    def physical():
        if relative.endswith('.log.zst'):
            compressed = hashlib.sha256() if compressed_hash is not None else None
            with _open_nginx(state, relative, db, raw_hash, compressed, compressed_size) as stream:
                raw = stream.read()
            if compressed is not None and compressed.hexdigest() != compressed_hash:
                raise ValueError('Compressed archive SHA-256 mismatch')
            return raw
        read = _read_zstd if relative.endswith('.jsonl.zst') else _read_gzip
        raw = read(state, relative, compressed_hash, compressed_size)
        if raw_hash is not None and hashlib.sha256(raw).hexdigest() != raw_hash:
            raise ValueError('Uncompressed archive SHA-256 mismatch')
        return raw

    return _resolve_archive(state, relative, db, packed, physical)


@contextmanager
def open_archive(state, relative, *, db=None):
    """Yield a seekable binary stream. Indexed Nginx frames are verified on demand."""
    state = Path(state).resolve()
    relative = _relative(relative)

    def physical():
        if relative.endswith('.log.zst'):
            return _open_nginx(state, relative, db)
        if relative.endswith('.jsonl.zst'):
            return io.BytesIO(_read_zstd(state, relative))
        return _open_legacy(state, relative)

    with _resolve_archive(state, relative, db,
                          lambda index, ref: io.BytesIO(_read_packed(index, state, relative, *ref)),
                          physical) as stream:
        yield stream


def archive_mtime_ns(state, relative, *, db=None):
    """Return the newest physical file mtime for the logical archive."""
    state = Path(state).resolve()
    relative = _relative(relative)

    def packed(index, ref):
        @lru_cache(maxsize=8)
        def mtime(path):
            return _safe_path(state, path).stat().st_mtime_ns

        return max((mtime(block[0]) for block, _, _ in _spans(index, relative, ref[1])), default=0)

    return _resolve_archive(state, relative, db, packed, lambda: _safe_path(state, relative).stat().st_mtime_ns)
