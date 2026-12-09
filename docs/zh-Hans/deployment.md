# 部署

[English](../deployment.md) | **简体中文**

在 Linux 上通过提供的 systemd unit 分阶段部署 LogNeko，逐步启用采集器、接收器和归档压实任务。

## 前提条件

- 带 systemd 的 Linux
- Python 3.13
- OpenSSH 客户端和服务器
- Nginx
- logrotate
- util-linux 提供的 flock

## 准备配置

创建本地工作区，并将配置模板复制到其中。

```bash
install -d -m 0700 local local/ssh
cp config/config.toml local/config.toml
```

替换 `local/config.toml` 中的示例值。为每个部署节点设置 `nodes.<node>.address`、`nodes.<node>.hostname` 和 `nodes.<node>.origin_addresses`。将冒烟测试使用的 HTTPS 主机添加到 `smoke` 组，并为 Nginx 设置证书路径。

公开示例使用 `archive.example.com`、`ingest.example.com` 和文档 IP 范围。

## 安装采集器

从仓库根目录运行。

```bash
bash deploy/deploy.sh collector --config local/config.toml
```

该命令仅在缺失时创建采集器账户和 SSH 密钥。验证对端主机密钥并保存用于校验的记录。使用已验证的 known-hosts 文件重新运行。

```bash
bash deploy/deploy.sh collector --config local/config.toml --known-hosts local/ssh/known_hosts
```

将采集器公钥复制到每个边缘或导出主机，作为该主机仓库树中的 `local/collector-key.pub`。

## 渲染模板

采集器密钥存在后，使用 `--config local/config.toml` 和 `--dry-run` 运行每个角色。试运行会渲染模板以供审阅。

```bash
bash deploy/deploy.sh collector --config local/config.toml --dry-run
bash deploy/deploy.sh edge-receiver local/collector-key.pub --config local/config.toml --dry-run
bash deploy/deploy.sh exporter local/collector-key.pub --config local/config.toml --dry-run
```

## 安装边缘或导出主机

对边缘接收器和导出器使用 `edge-receiver`。

```bash
bash deploy/deploy.sh edge-receiver local/collector-key.pub --config local/config.toml
```

对仅导出主机使用 `exporter`。

```bash
bash deploy/deploy.sh exporter local/collector-key.pub --config local/config.toml
```

当存在多个仅导出角色时，使用 `--node` 选择已配置的节点。

安装程序将所选角色文件和显式站点 TOML 复制到其配置的目标位置。采集器角色还会安装 `logneko` 启动器。

## 启动服务

在边缘接收器主机上，运行 `systemctl daemon-reload`，使用 `nginx -t` 验证配置，重新加载 Nginx，并启动 `logneko-receiver.service`。在采集器主机上，在已配置的情况下启用 `logneko-nginx.timer`、`logneko-edgeone.timer`、`logneko-daily.timer` 和 `logneko-qcloud.timer`。启用采集器本地接入时，将生成的 Nginx location 添加到其 TLS server 块，验证并重新加载 Nginx，然后启动 `logneko-local-receiver.service`。每个接收器使用各自不同的签名器。

## EdgeOne 辅助工具

`server.configure_eo` 是用于腾讯 EdgeOne 配置的可选管理辅助工具。它可以使用腾讯 SDK。在 `--create` 之前运行其预检，并使用与目标账户匹配的凭据。

## 安全

- 在 Nginx 处终止 TLS，并让接收器保持在回环地址上。
- 以最小权限和专用账户运行服务。
- 将签名密钥和私有凭据保存在权限模式为 0600 的文件中。
- 为导出使用专用身份。
- 通过受控的 known-hosts 数据验证 SSH 主机密钥。
- 通过文件路径传递密钥材料。

经典 CDN 直接解析使用操作系统解析器并验证主机名。

## 验证

检查每个已完成服务的 Result 并阅读 `reports/ingest.csv`。

```bash
PYTHONPATH=src python3 -m server.smoke --config local/config.toml
```

## 重新分区保留的归档

维护从 SQLite 备份开始，该备份通过 SQLite 的备份设施包含 WAL 内容，外加原始路径和应用程序。停止或暂停采集器，或持有采集器锁。使用 `PYTHONPATH=src python3 -m server.collector --config local/config.toml repartition-archives --dry-run` 预览，然后在不带 `--dry-run` 的情况下运行相同命令，验证输出，并恢复采集。

## 现有安装

使用能处理 WAL 的在线备份方式备份 SQLite 数据库，并备份原始日志文件、待处理的暂存队列、站点配置、凭据和用于校验的 SSH 主机密钥记录。停止现有定时器并等待正在运行的采集器完成。在停止接收器之前暂停投递，并保留任何排队批次。核对复制或移动的文件、配置路径和账户所有权。移除已被替代的 Nginx include，并使用 `nginx -t` 验证配置。验证后启用 `logneko-*` 单元，每份归档只运行一个采集器。状态文件名和持久化日志格式标识符保持兼容。在启用服务之前迁移现有文件和凭据。
