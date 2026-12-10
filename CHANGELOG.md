# Changelog

## Unreleased
- Compact qcloud logs into Zstandard blocks at level 9 by default. SQLite indexes the original log text and preserves batch identities, record order, and dated query views.
- Pack newly collected qcloud batches during daily maintenance. The collector and query environments require the `zstandard` Python package.
- Preview and migrate retained qcloud archives with `compact-qcloud`. See the [update guide](docs/update.md) for backup, verification, and rollback.

## 0.0.1
- Initial
