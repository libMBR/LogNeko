# Changelog

## Unreleased
- Compact qcloud logs into Zstandard blocks at level 9 by default. SQLite indexes the original log text and preserves batch identities, record order, and dated query views.
- Pack newly collected qcloud batches during daily maintenance. The collector and query environments require the `zstandard` Python package.
- Preview and migrate retained qcloud archives with `compact-qcloud`. See the [update guide](docs/update.md) for backup, verification, and rollback.
- Scroll shortcuts display `Top` and `Bottom` with the first letters highlighted.
- Log home screen: traffic totals still appear in the table; the status line no longer shows a traffic coverage notice.
- Pack up to 2,048 EdgeOne batches across collections with Zstandard level 9. Pending and historical gzip files remain queryable. Install `zstandard` for collectors and readers before [upgrading](docs/update.md).
- Stream rotated Nginx logs into indexed Zstandard archives. Each rotation keeps its original SHA-256 and line order, including files larger than 128 MiB. See [upgrading](docs/update.md) for `compact-nginx`.

## 0.0.1
- Initial
