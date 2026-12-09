# Deployment

**English** | [简体中文](zh-Hans/deployment.md)

Deploy LogNeko on Linux through the provided systemd units, using a staged rollout so collectors, receivers and compaction are enabled progressively.

## Prerequisites

- Linux with systemd
- Python 3.13
- OpenSSH client and server
- Nginx
- logrotate
- flock from util-linux

## Prepare configuration

Create a local workspace and copy the configuration template into it.

```bash
install -d -m 0700 local local/ssh
cp config/config.toml local/config.toml
```

Replace example values in `local/config.toml`. Set `nodes.<node>.address`, `nodes.<node>.hostname`, and `nodes.<node>.origin_addresses` for each deployed node. Add the HTTPS hosts used by smoke tests to the `smoke` group and set certificate paths for Nginx.

Public examples use `archive.example.com`, `ingest.example.com`, and documentation IP ranges.

## Install the collector

Run from the repository root.

```bash
bash deploy/deploy.sh collector --config local/config.toml
```

The command creates the collector account and SSH key only when they are missing. Verify the peer host keys and record the pins. Rerun with the verified known-hosts file.

```bash
bash deploy/deploy.sh collector --config local/config.toml --known-hosts local/ssh/known_hosts
```

Copy the collector public key to each edge or export host as `local/collector-key.pub` in that host's repository tree.

## Render templates

After the collector key exists, run each role with `--config local/config.toml` and `--dry-run`. The dry run renders templates for review.

```bash
bash deploy/deploy.sh collector --config local/config.toml --dry-run
bash deploy/deploy.sh edge-receiver local/collector-key.pub --config local/config.toml --dry-run
bash deploy/deploy.sh exporter local/collector-key.pub --config local/config.toml --dry-run
```

## Install an edge or export host

Use `edge-receiver` for an edge receiver and exporter.

```bash
bash deploy/deploy.sh edge-receiver local/collector-key.pub --config local/config.toml
```

Use `exporter` for an export-only host.

```bash
bash deploy/deploy.sh exporter local/collector-key.pub --config local/config.toml
```

Use `--node` to select a configured node when multiple export-only roles exist.

The installer copies the selected role files and the explicit site TOML to their configured destinations. The collector role also installs the `logneko` launcher.

## Start services

On the edge receiver host, run `systemctl daemon-reload`, validate the configuration with `nginx -t`, reload Nginx, and start `logneko-receiver.service`. On the collector host, enable `logneko-nginx.timer`, `logneko-edgeone.timer`, `logneko-daily.timer`, and `logneko-qcloud.timer` where configured. When collector-local intake is enabled, add the generated Nginx location to its TLS server block, validate and reload Nginx, then start `logneko-local-receiver.service`. Each receiver uses its own distinct signer.

## EdgeOne helper

`server.configure_eo` is an optional admin helper for Tencent EdgeOne configuration. It can use the Tencent SDK. Run its preflight before `--create` and use credentials that match the target account.

## Security

- Terminate TLS at Nginx and keep the receiver on loopback.
- Run services with least privilege and dedicated accounts.
- Keep signature keys and private credentials in files with mode 0600.
- Use a dedicated identity for exports.
- Verify SSH host keys through controlled known-hosts data.
- Pass key material by file path.

Classic CDN direct resolution uses the operating system resolver and validates the hostname.

## Verify

Check the Result of each completed service and read `reports/ingest.csv`.

```bash
PYTHONPATH=src python3 -m server.smoke --config local/config.toml
```

## Repartition a retained archive

Maintenance starts from a SQLite backup that includes WAL content through SQLite's backup facility, plus the raw paths and the application. Stop or pause collectors, or hold the collector lock. Preview with `PYTHONPATH=src python3 -m server.collector --config local/config.toml repartition-archives --dry-run`, then run the same command without `--dry-run`, verify the output, and resume collection.

## Existing installations

Back up the SQLite database with a WAL-aware online backup, raw log files, pending spools, site configuration, credentials, and SSH host pins. Stop existing timers and wait for active collectors to finish. Pause delivery before stopping receivers and preserve any queued batches. Verify copied or moved files, configured paths, and account ownership. Remove superseded Nginx includes and validate with `nginx -t`. Enable the `logneko-*` units after verification, with one active collector for each archive. State filenames and persisted log format identifiers remain compatible. Migrate existing files and credentials before enabling the services.
