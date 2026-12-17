# LogNeko 配置

[English](../configuration.md) | **简体中文**

LogNeko 读取 TOML 配置与 JSON 凭据文件。位于 `config/config.toml`。凭据结构见 `config/*.example.json`。

## 解析顺序

配置按以下顺序解析。

1. `--config PATH`
2. `LOGNEKO_CONFIG`
3. `/etc/logneko/config.toml`
4. 内置配置

选定的 TOML 覆盖层会递归合并到内置默认值之上，覆盖层中的数组会替换默认数组。选择依次通过 `--config`、环境、已安装配置，最后到默认值解析。显式路径无效会引发错误，加载在该处停止。安装程序会把选定的站点配置复制到所配置的配置目录。

## 凭据文件

将私有 JSON 文件保持为 0600 模式。在 TOML 中按路径引用每个 JSON 文件，并将机密值保留在该文件中。systemd 服务可通过 `LoadCredential` 接收凭据。可选的 CAM 辅助 JSON 支持云交付任务。

内置配置、示例和测试输出仅包含保留的示例值。请将仓库配置文件与测试输出视为公开材料。

## 分组

- `paths` 状态与日志的文件系统位置
- `nodes` 角色地址、主机名与源站地址
- `archive` 归档存储与摘要设置
- `client` 只读查看器默认值
- `ssh` 主机验证与远程命令设置
- `transfer` 暂存与批量传输设置
- `cdn` 经典 CDN 打包设置与主机名验证
- `receiver` 回环接收器设置
- `smoke` HTTPS 主机与冒烟配置
- `cloud_delivery` EdgeOne 交付与可选 CAM 辅助设置
- `deployment` 安装路径与服务模板设置

## 节点设置

在 `nodes.<node>` 下，为每个已部署节点设置 `address`、`hostname` 和 `origin_addresses`。在 `smoke` 组中设置冒烟测试所用的 HTTPS 主机，并在 `deployment.nginx` 中设置证书路径。

公开的 `config/config.toml` 提供了示例节点键 `collector`、`edge` 和 `origin`。站点 TOML 定义实际的节点键与主机名。在站点配置中，`archive.local_node` 和 `archive.edge_node` 标识两个接收节点。接收器与冒烟命令通过 `--profile` 接受已配置的节点键。

## 角色

在站点 TOML 中，`collector` 和 `edge-receiver` 解析为 `archive.local_node` 和 `archive.edge_node`。`exporter` 选择 `deployment.roles` 中唯一的仅导出角色。当存在多个仅导出角色时，使用 `--node` 选择已配置的节点。节点主机名位于 `nodes.<node>.hostname` 下。

- `collector` 拥有归档，并可选运行本地接收器。
- `edge-receiver` 接受已签名批次，并导出暂存与轮转日志。
- `exporter` 通过受限 SSH 提供轮转日志。

## 加载配置

向入口点传递 `--config local/config.toml` 以使用显式覆盖层。为站点路径设置 `LOGNEKO_CONFIG`。已安装的服务使用所配置的配置目录，并在服务需要凭据时使用 `LoadCredential`。

## 归档布局

日志按 UTC+08:00 的请求日期归档。EdgeOne 数据存放在 `raw/teo/<registrable-domain>/daily/YYYY/MM/DD`。站点配置 `cdn.account_id` 保存腾讯云 CDN 数字账号 ID。接收日期决定保留期。

每份 Nginx 轮转日志对应一个批次，按入库日存入 `raw/nginx/<节点>/YYYY/MM/DD/<sha256>.log.zst`。Zstandard 9 级压缩帧按完整行切分，目标大小为解压后 16 MiB。单行超过目标时独占一帧，上限为 128 MiB。SQLite 的 `nginx_frame` 表记录偏移量和行号，供读取器直接定位请求。批次哈希覆盖整份解压原文。

采集器跨轮次累积同一投递标签、同一入库日的 EdgeOne 批次，每组最多 2,048 批。每组按可注册域名和请求日分别写入 Zstandard 9 级 `.jsonl.zst` 分片。共享缓冲区以解压后 16 MiB 为切分目标，保持单条记录完整。待合包的 gzip 批次入库后即可查询。北京时间零点后的下一轮采集或每日维护会合并前一天的剩余批次。需要立即合包时，在采集锁下运行 `archive-teo`。

qcloud 原始文本压缩为 Zstandard 帧，存放于 `raw/qcloud/<account-id>/<full-host>/YYYY/MM/DD`。`cdn.block_bytes` 默认为 `4194304` 字节，`cdn.zstd_level` 默认为 `9`。每个数据块只包含同一接收日期的数据。主机或日期无法确定时，对应的路径分量为 `_unassigned`。SQLite 记录原批次和按日查询视图对应的字节范围，供查询和重算使用。

## 私有材料

工作区文件位于被 Git 忽略的 `local/` 目录下，已安装的站点配置位于所配置的配置目录下。私有凭据使用 `0600` 模式。通过文件系统权限保护备份，将 Git 忽略视为仓库提示。
