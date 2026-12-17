# Configuration

**English** | [简体中文](zh-Hans/configuration.md)

LogNeko reads TOML configuration and JSON credential files. The public baseline lives at `config/config.toml`. Credential shapes live in `config/*.example.json`.

## Resolution order

Configuration resolves in this order.

1. `--config PATH`
2. `LOGNEKO_CONFIG`
3. `/etc/logneko/config.toml`
4. bundled config

A selected TOML overlay merges recursively over the bundled defaults, and arrays in the overlay replace the default arrays. Selection resolves through `--config`, the environment, the installed configuration, then the default. An invalid explicit path raises an error and loading stops at that point. The installer copies the selected site configuration to the configured configuration directory.

## Credential files

Keep private JSON files at mode 0600. Reference each JSON file from TOML by path and keep the secret values in that file. systemd services can receive credentials through `LoadCredential`. The optional CAM helper JSON supports cloud delivery tasks.

Bundled configs, examples, and test outputs carry reserved example values only. Treat repository config files and test outputs as public material.

## Groups

- `paths` filesystem locations for state and logs
- `nodes` role addresses, hostnames, and origin addresses
- `archive` archive storage and summary settings
- `client` read-only viewer defaults
- `ssh` host verification and remote command settings
- `transfer` spool and batch transfer settings
- `cdn` classic CDN package settings and hostname validation
- `receiver` loopback receiver settings
- `smoke` HTTPS hosts and smoke profiles
- `cloud_delivery` EdgeOne delivery and optional CAM helper settings
- `deployment` install paths and service template settings

## Node settings

Under `nodes.<node>`, set `address`, `hostname`, and `origin_addresses` for each deployed node. Set the HTTPS hosts used by smoke tests in the `smoke` group and the certificate paths in `deployment.nginx`.

The public `config/config.toml` provides example node keys `collector`, `edge`, and `origin`. The site TOML defines the actual node keys and hostnames. Within the site configuration, `archive.local_node` and `archive.edge_node` identify the two receiving nodes. The receiver and smoke commands accept configured node keys through `--profile`.

## Roles

In site TOML, `collector` and `edge-receiver` resolve to `archive.local_node` and `archive.edge_node`. `exporter` selects the sole export-only role in `deployment.roles`. Use `--node` to select a configured node when multiple export-only roles exist. Node hostnames live under `nodes.<node>.hostname`.

- `collector` owns the archive and optionally runs a local receiver.
- `edge-receiver` accepts signed batches and exports the spool and rotated logs.
- `exporter` serves rotated logs over restricted SSH.

## Loading configuration

Pass `--config local/config.toml` to an entry point for an explicit overlay. Set `LOGNEKO_CONFIG` for a site path. The installed service uses the configured config directory and `LoadCredential` where a service needs credentials.

## Archive layout

Logs use request dates in UTC+08:00. EdgeOne data lands under `raw/teo/<registrable-domain>/daily/YYYY/MM/DD`. The site setting `cdn.account_id` holds the numeric Tencent CDN account ID. Receipt dates determine retention.

Each Nginx rotation is one batch under `raw/nginx/<node>/YYYY/MM/DD/<sha256>.log.zst` by receipt day. Zstandard level 9 frames target 16 MiB of complete lines. A single line can occupy a larger frame up to 128 MiB. SQLite stores offsets and line numbers in `nginx_frame` so the reader can open a request directly. The batch hash covers the original uncompressed bytes.

The collector groups up to 2,048 EdgeOne batches from the same feed and receipt day across collection runs. It writes Zstandard level 9 `.jsonl.zst` files by registrable domain and request day. The shared buffer targets 16 MiB of uncompressed data and keeps each record whole. Pending gzip batches are immediately queryable. The next collection or daily maintenance after midnight (UTC+8) packs the previous day’s remaining batches. Run `archive-teo` under the collector lock to pack partial groups immediately.

Compacted qcloud raw text is stored as Zstandard frames under `raw/qcloud/<account-id>/<full-host>/YYYY/MM/DD`. `cdn.block_bytes` defaults to `4194304` and `cdn.zstd_level` to `9`. Each block contains data from a single receipt day. An unassigned host or date component is written as `_unassigned`. SQLite maps each original receipt and dated view to its byte spans for queries and recounts.

## Private material

Workspace files live under the Git-ignored `local/` directory, and installed site configuration lives under the configured config directory. Private credentials use mode `0600`. Protect the backup with filesystem permissions, treating Git ignore as a repository hint.
