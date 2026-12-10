# LogNeko

**English** | [简体中文](docs/zh-Hans/README.md)

LogNeko is a set of log tools for web/HTTP requests. Includes backend(server), services(compress and rotate) and a curses based TUI viewer.

## Development checks

Keep an existing hook setup when one is already configured. The hook requires Python 3.13+ and a bash-like shell. It checks the staged snapshot for Python syntax, shell syntax, JSON/TOML validity, whitespace errors, and files under `local/`.

Run the check manually:

```sh
python scripts/check.py
```

## Documentation

- [Deployment](docs/deployment.md)
- [Update an existing installation](docs/update.md)
- [Configuration](docs/configuration.md)
- [Manual log read](docs/manual-log-read.md)
- [Changelog](CHANGELOG.md)
