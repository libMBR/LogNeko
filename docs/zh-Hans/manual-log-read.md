# 手动检索日志

[English](../manual-log-read.md) | **简体中文**

## 打包数据查询

日志的部分元数据（如日期、流量、请求状态）保留在 SQLite 数据库中，查询实际日志之前需要先查元数据的数据库。

在归档主机执行以下命令获取报表：

```bash
STATE=${STATE:-/var/lib/logneko}
DB="$STATE/traffic.sqlite3"
sed -n '1,5p' "$STATE/reports/daily.csv"
```

若报表暂未生成，可以直接查询索引：

```bash
sqlite3 -readonly "$DB" \
  "SELECT source, MIN(day), MAX(day) FROM daily GROUP BY source;"
```

有了日志域名、日期等信息，可以进一步缩小范围查询：

```bash
sqlite3 -readonly "$DB" \
  "SELECT source, host, SUM(requests), SUM(sent_bytes), SUM(errors)
     FROM daily
    WHERE day='2026-01-02' AND host='www.example.net'
    GROUP BY source, host;"
```

## 原始请求查询

如果需要进一步查询原始数据，先取原始请求的实际存储位置：

```sh
sqlite3 -readonly "$DB" "SELECT path FROM edge_segment WHERE day='2026-01-02' ORDER BY path LIMIT 5;"
```

使用 `DISTINCT` 列出请求日对应的 qcloud 定位符：

```sh
sqlite3 -readonly "$DB" "SELECT DISTINCT path FROM qcloud_part WHERE day='2026-01-02' ORDER BY path LIMIT 5;"
```

`day` 固定使用北京时间（UTC+8）的请求发生日。`teo` 类型数据收件日可以晚于请求日。

下方 EdgeOne 示例同时读取 Zstandard 分片、历史 gzip 分片和待合包的 gzip 批次。qcloud 的 `qcloud_part.path` 是逻辑定位符，使用 `shared.storage.open_archive` 通过 SQLite 索引读取数据。请在仓库根目录或应用安装目录运行示例。

## 一键打开日志

- teo: 修改命令的 `DAY`、`HOST` 并执行：

```bash
export STATE
DAY=2026-01-02 HOST=www.example.net PYTHONPATH=src python3 - <<'PY'
import json, os, sqlite3
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from shared.archive import archive_units, edge_archive_objects
from shared.storage import open_archive
state, tz = Path(os.environ["STATE"]), timezone(timedelta(hours=8))
uri = (state / "traffic.sqlite3").resolve().as_uri() + "?mode=ro"
db = sqlite3.connect(uri, uri=True)
host = os.environ["HOST"].strip().lower().split(":")[0].rstrip(".")
day, n = date.fromisoformat(os.environ["DAY"]), 0
for *_, path in archive_units(db, (day, day), 'teo'):
    with open_archive(state, path, db=db) as f:
        for rec in edge_archive_objects(f.read(), path):
            if not isinstance(rec, dict): continue
            if str(rec.get("RequestHost", "")).strip().lower().split(":")[0].rstrip(".") != host:
                continue
            try:
                ts = datetime.fromisoformat(rec["RequestTime"])
            except (KeyError, TypeError, ValueError):
                continue
            if ts.utcoffset() is None or ts.astimezone(tz).date() != day: continue
            print(json.dumps({"time": ts.astimezone(tz).isoformat(), "requestId": rec.get("RequestID"),
                              "status": rec.get("EdgeResponseStatusCode"), "method": rec.get("RequestMethod"),
                              "url": rec.get("RequestUrl"),
                              }, ensure_ascii=False))
            n += 1
            if n >= 5: raise SystemExit
PY
```

- QCloud:

```bash
DAY=2026-01-02 HOST=www.example.net PYTHONPATH=src python3 - <<'PY'
import os, json, sqlite3
from pathlib import Path
from shared.cdn import parse_line
from shared.storage import open_archive
STATE, DAY, HOST = (os.environ[k] for k in ("STATE", "DAY", "HOST"))
db = sqlite3.connect((Path(STATE) / "traffic.sqlite3").resolve().as_uri() + "?mode=ro", uri=True)
paths = [r[0] for r in db.execute(
    "SELECT DISTINCT path FROM qcloud_part WHERE day=?", (DAY,))]
db.close()

def top5():
    found = 0
    for path in paths:
        with open_archive(Path(STATE), path) as f:
            for line in f:
                rec = parse_line(line, with_request=True)
                if rec is None: continue
                when, host, size, status, monitor, hit, method, uri = rec
                if when.date().isoformat() != DAY or host != HOST: continue
                print(json.dumps({"when": when.isoformat(), "host": host, "bytes": size,
                                  "status": status, "method": method, "uri": uri},
                                 ensure_ascii=False))
                found += 1
                if found == 5:
                    return

top5()
PY
```


## Nginx 原始数据

```sh
sqlite3 -readonly "$DB" "SELECT stored_day, tag, path FROM batch WHERE source='nginx' AND path IS NOT NULL ORDER BY stored_day DESC, path LIMIT 5;"
```

输出依次为入库日、节点标签、相对路径。

将相对路径传给 `shared.storage.open_archive(state, path)`，逐行读取 gzip 或带索引的 Zstandard 日志。对于 `.log.zst`，先调用 `stream.seek_record(index)` 定位，再用 `stream.readline()` 读取。行号从零开始，包含空行和解析失败的行。归档和 `traffic.sqlite3` 需配套保存，读取器通过数据库定位各帧。
