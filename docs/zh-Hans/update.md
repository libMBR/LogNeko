# LogNeko 升级手册

[English](../update.md) | **简体中文**

## 1. 选择版本

选择已批准的版本或提交。查看对应的[更新日志](../../CHANGELOG.md)，确认依赖、配置和迁移要求。

## 2. 预检

在采集服务和查询命令使用的 Python 环境中安装 [requirements.txt](../../requirements.txt) 列出的依赖，确认两端均能导入 Nginx、EdgeOne 和 qcloud 使用的 `zstandard`。把已部署的站点 TOML 复制到私有的 `local/config.toml`，与目标版本的默认值比较，再按[部署指南](deployment.md)使用 `--config local/config.toml --dry-run` 预览所选角色的安装计划。

## 3. 暂停写入并备份

记录哪些定时器已启用且正在运行。停止归档定时器，等待正在运行的归档任务结束，持有采集器锁后再备份。用 SQLite `.backup` 备份 `traffic.sqlite3` 和存在时的 `classic-cdn.sqlite3`，将 WAL 中已提交的数据一并纳入备份。对备份库执行 `PRAGMA quick_check`。备份程序、systemd 单元、站点 TOML、凭据、SSH 身份及主机公钥记录、已归档原文和待处理队列。需要重启接收器时，先暂停投递并保留已入队的批次。

## 4. 安装角色

按[部署指南](deployment.md)安装所选角色。安装器可启用并启动 `deployment.roles.<collector-node>.enable_units` 中配置的单元。要让定时器保持停止直到验收完成，请在临时站点配置里为实际采集节点的角色表设置 `enable_units = []`。核对安装路径和文件所有权，然后重新加载 systemd。如果 Nginx 配置有变更，移除被替代的 include，执行 `nginx -t`，再重新加载 Nginx。验收后恢复预期的站点配置及原有定时器状态。

先升级查询客户端，再启用 EdgeOne 采集。历史 gzip 归档保留原位。采集器启动时建立待合包索引，新分片写为 `.jsonl.zst`。请验证两种分片及待合包批次的请求均可查询。回滚到仅支持 gzip 的版本时，请恢复升级前配套的数据备份。

### Nginx 轮转日志

先升级读取器，再升级采集器及所有 Nginx 导出端。导出端通过 SSH 流式传输 gzip，采集器将新日志存为带索引的 Zstandard 文件。历史 gzip 仍可读取。转换历史文件前，请同时备份数据库和归档，再以采集账号持锁运行预览。

```bash
cd /opt/logneko
flock /run/logneko/collect.lock python3 -m server.collector --config /etc/logneko/config.toml compact-nginx --dry-run
```

确认 `missing` 和 `errors` 均为零，并按 `bytes` 预留空间，另计文件系统分配和 SQLite 日志。去掉 `--dry-run` 运行同一命令。迁移会先校验各帧，再提交路径和索引变更，最后清理旧 gzip。重新预览，确认待迁移的 `batches` 为零，再打开一条历史请求。回滚时使用第 3 步同一备份点的数据库和原始归档。

## 5. 迁移 qcloud

迁移 qcloud 存储时，在采集主机上以服务账号执行以下命令，使用与定时采集任务相同的锁。示例使用默认安装路径；如有自定义配置，请替换为实际的程序、运行时锁和站点配置路径。

```bash
cd /opt/logneko
flock /run/logneko/collect.lock python3 -m server.collector --config /etc/logneko/config.toml compact-qcloud --dry-run
flock /run/logneko/collect.lock python3 -m server.collector --config /etc/logneko/config.toml compact-qcloud
```

确认预览结果中 `missing` 和 `errors` 都为零后，再执行第二条命令。压实完成后再次核对这两个计数。后续新批次由每日任务压实。

## 6. 验证

对现有的两个 SQLite 库执行 `PRAGMA quick_check`，并对照备份核对批次和报表计数。用 `logneko` 打开 qcloud 请求列表并查看一条原文。检查受影响服务的运行结果，验证此次变更涉及的接收链路。随后恢复已记录的定时器状态，核对下次执行时间。

## 7. 回滚

恢复状态前再次停止定时写入。从同一个回退点恢复程序、单元、配置、数据库和原始归档。保留快照之后收到的待处理批次和已归档数据，恢复采集前完成对账。重新加载 systemd，然后验证恢复后的查询和采集链路。
