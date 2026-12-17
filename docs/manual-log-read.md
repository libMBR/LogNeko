# Manual Log Read

**English** | [简体中文](zh-Hans/manual-log-read.md)

## Querying Packaged Data

Some of the log metadata (such as date, traffic, request status) is kept in a SQLite database; before querying the actual logs you need to query the metadata database first.

Run the following command on the archive host to get the report:

```bash
STATE=${STATE:-/var/lib/logneko}
DB="$STATE/traffic.sqlite3"
sed -n '1,5p' "$STATE/reports/daily.csv"
```

If the report has not been generated yet, you can query the index directly:

```bash
sqlite3 -readonly "$DB" \
  "SELECT source, MIN(day), MAX(day) FROM daily GROUP BY source;"
```

With information such as the log domain and date, you can narrow down the query further:

```bash
sqlite3 -readonly "$DB" \
  "SELECT source, host, SUM(requests), SUM(sent_bytes), SUM(errors)
     FROM daily
    WHERE day='2026-01-02' AND host='www.example.net'
    GROUP BY source, host;"
```

## Raw Request Query

If you need to query the raw data further, first get the actual storage location of the raw requests:

```sh
sqlite3 -readonly "$DB" "SELECT path FROM edge_segment WHERE day='2026-01-02' ORDER BY path LIMIT 5;"
```

Use `DISTINCT` to list qcloud locators for the request day:

```sh
sqlite3 -readonly "$DB" "SELECT DISTINCT path FROM qcloud_part WHERE day='2026-01-02' ORDER BY path LIMIT 5;"
```

`day` always uses the request occurrence date in Beijing time (UTC+8). The receipt date of `teo` type data may be later than the request date.

The EdgeOne example reads Zstandard and historical gzip segments plus pending gzip batches. For qcloud, `qcloud_part.path` is a logical locator. Use `shared.storage.open_archive` to resolve it through SQLite. Run these examples from the repository root or the installed application directory.

## Opening Logs with One Click

- teo: modify `DAY` and `HOST` in the command and execute:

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


## Nginx Raw Data

```sh
sqlite3 -readonly "$DB" "SELECT stored_day, tag, path FROM batch WHERE source='nginx' AND path IS NOT NULL ORDER BY stored_day DESC, path LIMIT 5;"
```

The output is, in order, the ingestion date, the node label, and the relative path.

Pass the relative path to `shared.storage.open_archive(state, path)` and iterate over the stream for gzip or indexed Zstandard logs. For `.log.zst`, call `stream.seek_record(index)` before `stream.readline()` to read a specific line. Indexes start at zero and include blank and unparsed lines. Keep `traffic.sqlite3` with the archive so the reader can find frame boundaries.
