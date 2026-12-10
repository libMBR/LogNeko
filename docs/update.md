# LogNeko Upgrade Runbook

**English** | [简体中文](zh-Hans/update.md)

## 1. Select the release

Choose the approved release or commit. Review its [changelog](../CHANGELOG.md) for dependency, configuration, and migration requirements.

## 2. Preflight

Install the dependencies listed in [requirements.txt](../requirements.txt) in the environments used by the collector and query command. For qcloud compaction, verify that the service Python can import `zstandard`. Copy the deployed site TOML to the private `local/config.toml`, compare it with the target defaults, and render the selected role plans with `--config local/config.toml --dry-run` as described in the [deployment guide](deployment.md).

## 3. Pause writes and back up

Record which timers are enabled and active. Stop the archive timers, wait for running archive jobs to finish, and take the backup under the collector lock. Use SQLite `.backup` for `traffic.sqlite3` and, if present, `classic-cdn.sqlite3` so the backup captures committed WAL data. Verify both backup databases with `PRAGMA quick_check`. Back up the application, systemd units, site TOML, credentials, SSH identities and host pins, retained raw files, and pending spools. If restarting a receiver, pause delivery and preserve queued batches.

## 4. Install roles

Install the selected roles using the commands in the [deployment guide](deployment.md). The installer can enable and start units from `deployment.roles.<collector-node>.enable_units`. To keep timers stopped until acceptance, set `enable_units = []` in the actual collector node’s role table in the temporary site overlay. Verify the installed paths and file ownership, then reload systemd. If Nginx configuration changed, retire superseded includes and run `nginx -t` before reloading it. After validation, restore the intended site configuration and prior timer state.

## 5. Migrate qcloud

For a release that introduces Zstandard storage, run the two commands below on the collector host as the service user with the same lock the scheduled collectors use. These examples use default installation paths; substitute the configured application, runtime lock, and site configuration paths for your installation.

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
