# LogNeko

[English](../../README.md) | **简体中文**

LogNeko 是一套用于 Web/HTTP 请求的日志工具。包括后端（服务器）、服务（压缩和轮转）以及基于 curses 的 TUI 查看器。

## 开发检查

若已配置现有 hook 设置，请保留。该 hook 需要 Python 3.13+ 和类似 bash 的 shell。它会检查暂存快照中的 Python 语法、shell 语法、JSON/TOML 有效性、空白错误以及 `local/` 下的文件。

手动运行检查：

```sh
python scripts/check.py
```

## 文档

- [部署](deployment.md)
- [更新已有安装](update.md)
- [配置](configuration.md)
- [手动读取日志](manual-log-read.md)
- [更新日志](../../CHANGELOG.md)
