# Repository instructions

Complete documentation and release notes in the same change as any logic, CLI, configuration, schema, or deployment behavior update.

- Update the affected pages in `docs/` and their counterparts in `docs/zh-Hans/`.
- Add a user-facing entry under `Unreleased` in [CHANGELOG.md](CHANGELOG.md). Include changes to behavior, dependencies, and migration steps when applicable.
- Keep upgrade and rollback steps in the [update guide](docs/update.md).
- Assign a version when cutting a release. Preserve published changelog entries.
- Verify commands, flags, links, and parity between the English and Simplified Chinese pages.

Keep site-specific settings and operational records in `local/`.
