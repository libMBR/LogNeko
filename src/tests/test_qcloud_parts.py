import gzip
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import shared.archive as archive
from shared.qcloud_parts import migrate_qcloud, partition_qcloud


def sha(data):
    return hashlib.sha256(data).hexdigest()


def row(stamp, ending=b'\n'):
    return (stamp + b' 192.0.2.1 example.net /item 12 1 2 200 "referer" 1 "agent" '
            b'"cookie" GET HTTP/1.1 hit' + ending)


class QcloudParts(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = archive.database(self.state)
        self.addCleanup(self.db.close)
        self.account = '123456'

    def plan(self, raw, *, tag='mainland'):
        data = gzip.compress(raw, mtime=37)
        return partition_qcloud(self.state, self.account, sha(raw), raw, data, tag=tag)

    def batch(self, raw, *, tag='mainland', mtime=37):
        digest = sha(raw)
        data = gzip.compress(raw, mtime=mtime)
        old = f'raw/qcloud/{tag}/2028/03/02/{digest}.gz'
        path = self.state / old
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        with self.db:
            self.db.execute('''INSERT INTO batch VALUES ('qcloud',?,?,?, ?,?,?,?,?)''',
                            (tag, digest, '2028-03-02', old, sha(data), len(data), 17, 3))
        return digest, old, data

    def test_one_day_retains_exact_gzip_and_line_endings(self):
        raw = row(b'20280229235959', b'\r\n') + row(b'20280229000100', b'')
        path, parts, data = self.plan(raw)
        suffix = '--' + sha(b'mainland')
        self.assertEqual(path, f'raw/qcloud/{self.account}/2028/02/29/{sha(raw)}{suffix}.gz')
        self.assertEqual(data, gzip.compress(raw, mtime=37))
        self.assertEqual(parts, [('2028-02-29', path, data)])
        self.assertEqual(gzip.decompress(data), raw)
        self.assertFalse((self.state / 'raw').exists())

    def test_midnight_splits_keep_each_days_original_line_order(self):
        first = row(b'20280229235959', b'\r\n')
        second = row(b'20280301000000')
        third = row(b'20280229235958', b'')
        raw = first + second + third
        path, parts, data = self.plan(raw)
        suffix = '--' + sha(b'mainland')
        self.assertEqual(path, f'raw/qcloud/{self.account}/receipts/{sha(raw)}{suffix}.gz')
        self.assertEqual(gzip.decompress(data), raw)
        self.assertEqual([(day, gzip.decompress(part)) for day, _, part in parts],
                         [('2028-02-29', first + third), ('2028-03-01', second)])
        self.assertIn('/2028/02/29/', parts[0][1])
        self.assertIn(sha(raw), parts[0][1])
        self.assertEqual(self.plan(raw), (path, parts, data))
        overseas = self.plan(raw, tag='overseas')
        self.assertNotEqual(parts[0][1], overseas[1][0][1])

    def test_malformed_rows_use_only_complete_valid_timestamps(self):
        dated = b'20280229010203 malformed\r\n'
        undated = (b'20270229010203 malformed\n20280229240000 bad-hour\n'
                   b'202802290102030 too-long\n20280229010203suffix\n'
                   b'not-a-timestamp\n')
        path, parts, data = self.plan(dated + undated)
        self.assertIn('/receipts/', path)
        self.assertEqual([(day, gzip.decompress(part)) for day, _, part in parts],
                         [('2028-02-29', dated)])
        self.assertEqual(gzip.decompress(data), dated + undated)
        original, children, preserved = self.plan(undated)
        self.assertIn('/receipts/', original)
        self.assertEqual(children, [])
        self.assertEqual(gzip.decompress(preserved), undated)
        self.assertEqual(self.plan(b'')[1], [])

    def test_account_identifier_is_ascii_digits(self):
        for account in ('', '１２３', '1' * 21, '../123', '123\n', 123, None):
            with self.subTest(account=account), self.assertRaises(ValueError):
                partition_qcloud(self.state, account, sha(b''), b'', gzip.compress(b''))
        self.assertIn('raw/qcloud/0/receipts/',
                      partition_qcloud(self.state, '0', sha(b''), b'', gzip.compress(b''))[0])

    def test_migration_preserves_receipts_counters_and_is_restartable(self):
        raw = row(b'20280229235959') + row(b'20280301000000', b'')
        digest, old, data = self.batch(raw)
        before = self.db.execute('SELECT source,tag,hash,stored_day,compressed_hash,bytes,rows,invalid FROM batch').fetchall()
        report = migrate_qcloud(self.db, self.state, self.account)
        self.assertEqual((report['moved'], report['parts'], report['errors']), (1, 2, 0))
        self.assertFalse((self.state / old).exists())
        original, = self.db.execute('SELECT path FROM batch').fetchone()
        self.assertEqual((self.state / original).read_bytes(), data)
        self.assertEqual(self.db.execute('SELECT source,tag,hash,stored_day,compressed_hash,bytes,rows,invalid FROM batch').fetchall(), before)
        children = self.db.execute('SELECT day,path FROM qcloud_part ORDER BY day').fetchall()
        for path, raw_hash in self.db.execute('SELECT path,raw_hash FROM qcloud_part'):
            self.assertEqual(raw_hash, sha(gzip.decompress((self.state / path).read_bytes())))
        self.assertEqual([day for day, _ in children], ['2028-02-29', '2028-03-01'])
        self.assertEqual([gzip.decompress((self.state / path).read_bytes()) for _, path in children],
                         [row(b'20280229235959'), row(b'20280301000000', b'')])
        repeated = migrate_qcloud(self.db, self.state, self.account)
        self.assertEqual((repeated['moved'], repeated['errors']), (0, 0))
        self.assertEqual(self.db.execute('SELECT * FROM archive_gc').fetchall(), [])

    def test_resume_after_file_write_before_index_commit(self):
        raw = row(b'20280229235959') + row(b'20280301000000')
        _, old, _ = self.batch(raw)
        save = archive.save

        def interrupted(path, data):
            save(path, data)
            raise OSError('interrupted after durable write')

        with patch.object(archive, 'save', interrupted), self.assertRaises(OSError):
            migrate_qcloud(self.db, self.state, self.account)
        self.assertEqual(self.db.execute('SELECT path FROM batch').fetchone(), (old,))
        self.assertTrue(self.db.execute('SELECT path FROM archive_gc').fetchall())
        report = migrate_qcloud(self.db, self.state, self.account)
        self.assertEqual((report['moved'], report['errors']), (1, 0))
        self.assertFalse((self.state / old).exists())
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM qcloud_part').fetchone(), (2,))
        self.assertEqual(self.db.execute('SELECT * FROM archive_gc').fetchall(), [])

    def test_dry_run_does_not_create_schema_or_change_files(self):
        self.batch(row(b'20280229235959'))
        before = tuple(self.db.iterdump())
        files = {path: path.read_bytes() for path in self.state.rglob('*.gz')}
        report = migrate_qcloud(self.db, self.state, self.account, dry_run=True)
        self.assertEqual((report['files'], report['parts'], report['errors']), (1, 1, 0))
        self.assertEqual(tuple(self.db.iterdump()), before)
        self.assertEqual({path: path.read_bytes() for path in self.state.rglob('*.gz')}, files)

    def test_migration_rejects_changed_compressed_representation(self):
        raw = row(b'20280229235959')
        _, old, _ = self.batch(raw)
        (self.state / old).write_bytes(gzip.compress(raw, mtime=99))
        report = migrate_qcloud(self.db, self.state, self.account)
        self.assertEqual((report['moved'], report['errors']), (0, 1))
        self.assertEqual(self.db.execute('SELECT path FROM batch').fetchone(), (old,))
        self.assertTrue((self.state / old).exists())

    def test_single_day_and_undated_migration_keep_originals(self):
        raw = row(b'20280229235959', b'')
        digest, _, data = self.batch(raw)
        undated, _, unknown = self.batch(b'unknown timestamp\n')
        report = migrate_qcloud(self.db, self.state, self.account)
        self.assertEqual((report['moved'], report['parts']), (2, 1))
        part, = self.db.execute('SELECT path FROM qcloud_part WHERE batch_hash=?', (digest,)).fetchone()
        self.assertEqual(self.db.execute('SELECT raw_hash FROM qcloud_part WHERE batch_hash=?',
                                         (digest,)).fetchone(), (digest,))
        self.assertEqual((self.state / part).read_bytes(), data)
        original, = self.db.execute('SELECT path FROM batch WHERE hash=?', (undated,)).fetchone()
        self.assertIn('/receipts/', original)
        self.assertEqual((self.state / original).read_bytes(), unknown)

    def test_migration_preserves_separate_feed_parts_for_identical_payloads(self):
        raw = row(b'20280229235959') + row(b'20280301000000')
        digest, _, data = self.batch(raw)
        _, _, overseas = self.batch(raw, tag='overseas', mtime=99)
        report = migrate_qcloud(self.db, self.state, self.account)
        self.assertEqual((report['moved'], report['parts'], report['errors']), (2, 4, 0))
        children = self.db.execute('SELECT tag,day,path FROM qcloud_part ORDER BY tag,day').fetchall()
        self.assertEqual(len({path for _, _, path in children}), 4)
        for _, day, path in children:
            expected = row(b'20280229235959') if day == '2028-02-29' else row(b'20280301000000')
            self.assertEqual(gzip.decompress((self.state / path).read_bytes()), expected)
        originals = self.db.execute('SELECT path FROM batch WHERE hash=?', (digest,)).fetchall()
        self.assertEqual(len({original for original, in originals}), 2)
        self.assertCountEqual([(self.state / original).read_bytes() for original, in originals],
                              [data, overseas])
