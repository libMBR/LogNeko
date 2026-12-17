# LogNeko Upgrade Runbook

**English** | [简体中文](zh-Hans/update.md)

## 1. Select the release

Choose the approved release or commit. Review its [changelog](../CHANGELOG.md) for dependency, configuration, and migration requirements.

## 2. Preflight

Install [requirements.txt](../requirements.txt) in the collector and query environments. Verify that both can import `zstandard` for Nginx, EdgeOne and qcloud. Copy the deployed site TOML to the private `local/config.toml`, compare it with the target defaults, and preview the selected roles with `--config local/config.toml --dry-run` as described in the [deployment guide](deployment.md).

## 3. Pause writes and back up

Record which timers are enabled and active. Stop the archive timers, wait for running archive jobs to finish, and take the backup under the collector lock. Use SQLite `.backup` for `traffic.sqlite3` and, if present, `classic-cdn.sqlite3` so the backup captures committed WAL data. Verify both backup databases with `PRAGMA quick_check`. Back up the application, systemd units, site TOML, credentials, SSH identities and host pins, retained raw files, and pending spools. If restarting a receiver, pause delivery and preserve queued batches.

## 4. Install roles

Install the selected roles using the commands in the [deployment guide](deployment.md). The installer can enable and start units from `deployment.roles.<collector-node>.enable_units`. To keep timers stopped until acceptance, set `enable_units = []` in the actual collector node’s role table in the temporary site overlay. Verify the installed paths and file ownership, then reload systemd. If Nginx configuration changed, retire superseded includes and run `nginx -t` before reloading it. After validation, restore the intended site configuration and prior timer state.

Upgrade query clients before enabling EdgeOne collection. Existing gzip archives remain in place. The collector creates the pending-batch index at startup and writes new segments as `.jsonl.zst`. Verify requests from both formats and pending batches. Older gzip-only clients require the matching pre-upgrade backup for rollback.

### Nginx rotations

Upgrade readers first, then the collector and all Nginx exporters. The exporters stream gzip over SSH. New rotations use indexed Zstandard on the collector. Readers also support retained gzip files. To convert those files, run the preview as the collector user under the collector lock after backing up the database and archives together.

```bash
cd /opt/logneko
flock /run/logneko/collect.lock python3 -m server.collector --config /etc/logneko/config.toml compact-nginx --dry-run
```

Check that `missing` and `errors` are zero. Reserve at least the reported `bytes` plus space for file allocation and the SQLite journal. Run the same command with `--dry-run` removed. The migration verifies the frames before committing the path and index changes, then retires the old gzip files. Repeat the preview to confirm zero remaining `batches`, and open a historical request. Use the matching database and raw files from step 3 for rollback.

## 5. Migrate qcloud

For a qcloud storage migration, run the two commands below on the collector host as the service user with the same lock the scheduled collectors use. These examples use default installation paths; substitute the configured application, runtime lock, and site configuration paths for your installation.

```bash
cd /opt/logneko
flock /run/logneko/collect.lock python3 -m server.collector --config /etc/logneko/config.toml compact-qcloud --dry-run
flock /run/logneko/collect.lock python3 -m server.collector --config /etc/logneko/config.toml compact-qcloud
```

Run the second command after the preview reports zero `missing` and `errors`. Check those counters again after compaction. The daily service packs newly received batches thereafter.

## 6. Validate

Run SQLite `PRAGMA quick_check` on both databases where present, and compare batch and report counts with the backup. Use `logneko` to open a qcloud request list and inspect a raw record. Check the results of the affected services and verify the receiver paths changed by the update. Then restore the recorded timer state and verify the next scheduled runs.

## 7. Roll back

Stop scheduled writes again before restoring state. Restore the application, units, configuration, database, and raw archives from the same recovery point. Preserve any queued deliveries and archive data received after the backup for reconciliation before resuming collection. Reload systemd and verify the restored query and collection paths.
