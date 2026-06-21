# IP/Domain Categorization & Data Source Status Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Zscaler/Bluecoat-style URL/IP categorization (Social Media, Streaming, Malware, ...) to `/client`, `/targets`, `/`, and `/topology`, auto-populated from a UT1 blacklist feed + cloud-org heuristic + best-effort Cloudflare Radar lookups, with manual override, and add a new `/sources` page showing sync status of all external feeds.

**Architecture:** New shared SQLite tables (`url_categories`, `domain_category_map`, `feed_status`) plus 3 new `ip_metadata` columns. A shared `vm/importer/categorization_schema.py` module creates/seeds these idempotently (mirroring the existing no-migration-framework pattern: `ALTER TABLE ... ADD COLUMN` wrapped in try/except). A new `vm/importer/feed_status.py` helper records feed health, called from existing importer scripts plus two new scripts (`update_category_feed.py` for the daily UT1 sync, `categorize_ips.py` for the 5-min classification pass). `vm/webapp/db.py` gains category-aware helpers used by graph/topology/targets endpoints and a new `/sources` status endpoint. Templates get category dropdowns/badges/filters following existing UI patterns (Cytoscape `dimmed`-style classes, existing known-good toggle, existing nav-link pattern).

**Tech Stack:** Python 3 (stdlib `sqlite3`, `urllib`/`requests`, `tarfile`), FastAPI + Jinja2, Cytoscape.js, Tailwind CSS. No pytest — standalone `python3 test_*.py` scripts with temp SQLite DBs.

---

## Task 1: Category schema module + ip_metadata columns

**Files:**
- Create: `vm/importer/categorization_schema.py`
- Test: `vm/importer/test_categorization_schema.py`

- [ ] **Step 1: Write the failing test**

```python
# vm/importer/test_categorization_schema.py
import os
import sqlite3
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"

conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())

import categorization_schema as cs

cs.ensure_categorization_schema(conn)

# url_categories seeded with all 18 rows
rows = conn.execute("SELECT id, name, color FROM url_categories ORDER BY id").fetchall()
assert len(rows) == 18, f"expected 18 categories, got {len(rows)}"
assert rows[0] == (1, "Advertising & Tracking", "#f97316"), rows[0]
assert rows[1] == (2, "Social Media", "#3b82f6"), rows[1]
assert rows[16] == (17, "Cloud / CDN / Hosting", "#94a3b8"), rows[16]
assert rows[17] == (18, "Religion & Associations", "#a3a3a3"), rows[17]

# new ip_metadata columns exist
cols = {row[1] for row in conn.execute("PRAGMA table_info(ip_metadata)")}
assert "url_category_id" in cols
assert "url_category_source" in cols
assert "url_category_checked_at" in cols

# domain_category_map and feed_status tables exist
conn.execute("SELECT * FROM domain_category_map")
conn.execute("SELECT * FROM feed_status")

# idempotent: calling again does not raise and does not duplicate seed rows
cs.ensure_categorization_schema(conn)
rows2 = conn.execute("SELECT COUNT(*) FROM url_categories").fetchone()[0]
assert rows2 == 18, f"re-running duplicated rows: {rows2}"

conn.close()
os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/importer && python3 test_categorization_schema.py`
Expected: `ModuleNotFoundError: No module named 'categorization_schema'`

- [ ] **Step 3: Write the implementation**

```python
# vm/importer/categorization_schema.py
"""Shared URL/IP category taxonomy + schema helpers (categorization feature).

Mirrors the existing no-migration-framework pattern: tables are created with
CREATE TABLE IF NOT EXISTS, seed rows with INSERT OR IGNORE, and new columns
on existing tables via ALTER TABLE wrapped in try/except OperationalError.
"""
import sqlite3

# (id, name, color) — Zscaler/Bluecoat-style curated taxonomy.
# NULL / no ip_metadata.url_category_id = "Uncategorized" (handled in webapp db.py).
URL_CATEGORIES = [
    (1, "Advertising & Tracking", "#f97316"),
    (2, "Social Media", "#3b82f6"),
    (3, "Streaming & Media", "#a855f7"),
    (4, "Gaming", "#ec4899"),
    (5, "Gambling", "#eab308"),
    (6, "Adult Content", "#be123c"),
    (7, "Shopping & E-Commerce", "#14b8a6"),
    (8, "News & Press", "#64748b"),
    (9, "File Sharing", "#f59e0b"),
    (10, "Malware & Phishing", "#dc2626"),
    (11, "VPN & Proxy", "#6366f1"),
    (12, "Finance & Banking", "#16a34a"),
    (13, "Education", "#0ea5e9"),
    (14, "Job Search", "#84cc16"),
    (15, "Dating", "#f472b6"),
    (16, "Webmail & Communication", "#06b6d4"),
    (17, "Cloud / CDN / Hosting", "#94a3b8"),
    (18, "Religion & Associations", "#a3a3a3"),
]

CATEGORY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS url_categories (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,
    color   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_category_map (
    domain      TEXT PRIMARY KEY,
    category_id INTEGER NOT NULL REFERENCES url_categories(id),
    source      TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS feed_status (
    name             TEXT PRIMARY KEY,
    label            TEXT NOT NULL,
    last_run         INTEGER,
    last_success     INTEGER,
    record_count     INTEGER,
    status           TEXT,
    message          TEXT,
    interval_seconds INTEGER NOT NULL
);
"""

# New ip_metadata columns: (name, type/constraint suffix for ADD COLUMN)
IP_METADATA_COLUMNS = [
    ("url_category_id", "INTEGER REFERENCES url_categories(id)"),
    ("url_category_source", "TEXT"),
    ("url_category_checked_at", "INTEGER"),
]


def ensure_categorization_schema(conn):
    """Idempotently create category tables, seed url_categories, add ip_metadata columns.

    Does NOT commit — caller is responsible for conn.commit().
    """
    conn.executescript(CATEGORY_SCHEMA_SQL)
    conn.executemany(
        "INSERT OR IGNORE INTO url_categories (id, name, color) VALUES (?, ?, ?)",
        URL_CATEGORIES,
    )
    for col_name, col_def in IP_METADATA_COLUMNS:
        try:
            conn.execute(f"ALTER TABLE ip_metadata ADD COLUMN {col_name} {col_def}")
        except sqlite3.OperationalError:
            pass
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/importer && python3 test_categorization_schema.py`
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add vm/importer/categorization_schema.py vm/importer/test_categorization_schema.py
git commit -m "feat: add URL/IP category schema + seed data"
```

---

## Task 2: Wire schema into import_flows.py

**Files:**
- Modify: `vm/importer/import_flows.py`
- Test: `vm/importer/test_import_flows_categorization.py`

- [ ] **Step 1: Write the failing test**

This is a black-box subprocess test: run `import_flows.py` against an empty NFCAPD directory + temp DB, then verify the category tables exist afterwards.

```python
# vm/importer/test_import_flows_categorization.py
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)
os.unlink(db_path)  # import_flows.py creates it fresh

empty_dir = tempfile.mkdtemp()

env = dict(os.environ)
env["NETWATCH_DB"] = db_path
env["NFCAPD_DIR"] = empty_dir

script = Path(__file__).parent / "import_flows.py"
result = subprocess.run(
    [sys.executable, str(script)],
    env=env, capture_output=True, text=True, timeout=120,
)
assert result.returncode == 0, f"import_flows.py failed:\n{result.stdout}\n{result.stderr}"

conn = sqlite3.connect(db_path)
rows = conn.execute("SELECT COUNT(*) FROM url_categories").fetchone()[0]
assert rows == 18, f"expected 18 url_categories, got {rows}"
cols = {row[1] for row in conn.execute("PRAGMA table_info(ip_metadata)")}
assert "url_category_id" in cols
conn.close()

os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/importer && python3 test_import_flows_categorization.py`
Expected: `AssertionError: expected 18 url_categories, got 0` (table doesn't exist yet → sqlite3.OperationalError, surfaces as assertion/exception)

- [ ] **Step 3: Write the implementation**

In `vm/importer/import_flows.py`, find `main()` where it does:

```python
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA_PATH.read_text())
```

Add the categorization schema call immediately after, with a commit (since `executescript` for CREATE TABLE doesn't need one, but the seed `INSERT OR IGNORE` does):

```python
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA_PATH.read_text())

    from categorization_schema import ensure_categorization_schema
    ensure_categorization_schema(conn)
    conn.commit()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/importer && python3 test_import_flows_categorization.py`
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add vm/importer/import_flows.py vm/importer/test_import_flows_categorization.py
git commit -m "feat: initialize category schema on every import_flows run"
```

---

## Task 3: feed_status.py shared helper

**Files:**
- Create: `vm/importer/feed_status.py`
- Test: `vm/importer/test_feed_status.py`

- [ ] **Step 1: Write the failing test**

```python
# vm/importer/test_feed_status.py
import os
import sqlite3
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())

import categorization_schema as cs
cs.ensure_categorization_schema(conn)
conn.commit()

import feed_status as fs

# first call: ok, sets last_run + last_success
fs.record_feed_status(conn, "tranco", "Tranco Top-Domains", 100000, "ok", None, 86400, now=1000)
conn.commit()
row = conn.execute(
    "SELECT label, last_run, last_success, record_count, status, message, interval_seconds "
    "FROM feed_status WHERE name = 'tranco'"
).fetchone()
assert row == ("Tranco Top-Domains", 1000, 1000, 100000, "ok", None, 86400), row

# second call: error — last_run advances, last_success is preserved (COALESCE)
fs.record_feed_status(conn, "tranco", "Tranco Top-Domains", None, "error", "timeout", 86400, now=2000)
conn.commit()
row = conn.execute(
    "SELECT last_run, last_success, record_count, status, message FROM feed_status WHERE name = 'tranco'"
).fetchone()
assert row == (2000, 1000, None, "error", "timeout"), row

# third call: ok again — last_success advances to new now
fs.record_feed_status(conn, "tranco", "Tranco Top-Domains", 100500, "ok", None, 86400, now=3000)
conn.commit()
row = conn.execute(
    "SELECT last_run, last_success, record_count, status FROM feed_status WHERE name = 'tranco'"
).fetchone()
assert row == (3000, 3000, 100500, "ok"), row

conn.close()
os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/importer && python3 test_feed_status.py`
Expected: `ModuleNotFoundError: No module named 'feed_status'`

- [ ] **Step 3: Write the implementation**

```python
# vm/importer/feed_status.py
"""Shared helper for recording external-feed sync status (surfaced on /sources)."""
import time


def record_feed_status(conn, name, label, record_count, status, message, interval_seconds, now=None):
    """Upsert a row into feed_status.

    - `last_run` is always set to `now`.
    - `last_success` is set to `now` only if status == "ok"; otherwise the
      previous `last_success` is preserved via COALESCE.
    - Does not commit — caller is responsible for conn.commit().
    """
    if now is None:
        now = int(time.time())
    last_success = now if status == "ok" else None
    conn.execute(
        """
        INSERT INTO feed_status (name, label, last_run, last_success, record_count, status, message, interval_seconds)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(name) DO UPDATE SET
            label = excluded.label,
            last_run = excluded.last_run,
            last_success = COALESCE(excluded.last_success, feed_status.last_success),
            record_count = excluded.record_count,
            status = excluded.status,
            message = excluded.message,
            interval_seconds = excluded.interval_seconds
        """,
        (name, label, now, last_success, record_count, status, message, interval_seconds),
    )
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/importer && python3 test_feed_status.py`
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add vm/importer/feed_status.py vm/importer/test_feed_status.py
git commit -m "feat: add feed_status recording helper for /sources page"
```

---

## Task 4: db.py — schema bootstrap, category list, ip_detail, manual override

**Files:**
- Modify: `vm/webapp/db.py`
- Test: `vm/webapp/test_url_categories.py`

- [ ] **Step 1: Write the failing test**

```python
# vm/webapp/test_url_categories.py
import os
import sqlite3
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent.parent / "importer" / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good) "
    "VALUES ('1.2.3.4', 'US', 13335, 'Cloudflare', 'example.com', 0, 0)"
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

# get_conn() bootstraps url_categories etc.
conn = db.get_conn()
rows = conn.execute("SELECT COUNT(*) FROM url_categories").fetchone()[0]
assert rows == 18, rows
conn.close()

# list_url_categories includes synthetic "Uncategorized" first
cats = db.list_url_categories()
assert cats[0] == {"id": None, "name": "Uncategorized", "color": "#475569"}, cats[0]
assert len(cats) == 19, len(cats)
assert cats[1]["name"] == "Advertising & Tracking"

# ip_detail for unclassified IP
detail = db.ip_detail("1.2.3.4")
assert detail["ip"] == "1.2.3.4"
assert detail["domain"] == "example.com"
assert detail["url_category_id"] is None
assert detail["url_category_name"] == "Uncategorized"
assert detail["url_category_source"] is None

# ip_detail for unknown IP
assert db.ip_detail("9.9.9.9") is None

# set_url_category: manual override
db.set_url_category("1.2.3.4", 17)  # Cloud/CDN/Hosting
detail = db.ip_detail("1.2.3.4")
assert detail["url_category_id"] == 17
assert detail["url_category_name"] == "Cloud / CDN / Hosting"
assert detail["url_category_source"] == "manual"

# set_url_category: clear override (None)
db.set_url_category("1.2.3.4", None)
detail = db.ip_detail("1.2.3.4")
assert detail["url_category_id"] is None
assert detail["url_category_source"] is None

os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/webapp && python3 test_url_categories.py`
Expected: `AttributeError: module 'db' has no attribute 'list_url_categories'`

- [ ] **Step 3: Write the implementation**

In `vm/webapp/db.py`, add near the top (after existing imports):

```python
from categorization_schema import ensure_categorization_schema, URL_CATEGORIES
```

Since `vm/webapp/` and `vm/importer/` are separate directories/execution contexts, add `vm/importer/` to `sys.path` for this import. At the very top of `db.py`, before other imports that might need it:

```python
import sys
from pathlib import Path as _Path
sys.path.insert(0, str(_Path(__file__).resolve().parent.parent / "importer"))
from categorization_schema import ensure_categorization_schema, URL_CATEGORIES
```

Add the synthetic "Uncategorized" entry as a module constant, near other constants:

```python
UNCATEGORIZED = {"id": None, "name": "Uncategorized", "color": "#475569"}
```

In `get_conn()`, after the existing `device_categories`/`device_category_assignments` `executescript` block (and before the function returns `conn`), call the shared bootstrap and commit:

```python
    ensure_categorization_schema(conn)
    conn.commit()
```

Add helper functions near the other small helpers (e.g. near `_ip_metadata`):

```python
def _url_categories(conn):
    """Return {id: {"id":, "name":, "color":}} for all curated categories."""
    rows = conn.execute("SELECT id, name, color FROM url_categories").fetchall()
    return {r[0]: {"id": r[0], "name": r[1], "color": r[2]} for r in rows}


def _url_category_fields(meta, url_cats):
    """Build the url_category_* fields for a graph/topology/target node.

    `meta` is an ip_metadata row dict (or {} if none); `url_cats` is the
    dict returned by _url_categories(). Falls back to UNCATEGORIZED.
    """
    cat_id = meta.get("url_category_id") if meta else None
    cat = url_cats.get(cat_id, UNCATEGORIZED) if cat_id is not None else UNCATEGORIZED
    return {
        "url_category_id": cat["id"],
        "url_category_name": cat["name"],
        "url_category_color": cat["color"],
    }


def list_url_categories():
    """Return all curated categories plus a synthetic 'Uncategorized' entry, for UI dropdowns."""
    conn = get_conn()
    cats = _url_categories(conn)
    conn.close()
    result = [UNCATEGORIZED]
    for cat_id in sorted(cats):
        result.append(cats[cat_id])
    return result


def ip_detail(ip):
    """Return full metadata + category info for one IP, or None if unknown."""
    conn = get_conn()
    row = conn.execute(
        "SELECT ip, country, asn, org, domain, threat_level, is_known_good, "
        "url_category_id, url_category_source "
        "FROM ip_metadata WHERE ip = ?",
        (ip,),
    ).fetchone()
    if row is None:
        conn.close()
        return None
    url_cats = _url_categories(conn)
    conn.close()
    meta = {
        "ip": row[0], "country": row[1], "asn": row[2], "org": row[3],
        "domain": row[4], "threat_level": row[5], "is_known_good": row[6],
        "url_category_id": row[7], "url_category_source": row[8],
    }
    meta.update(_url_category_fields(meta, url_cats))
    return meta


def set_url_category(ip, category_id):
    """Set (or clear) the manual category override for an IP.

    category_id=None clears the override entirely (resumes automatic
    classification on the next categorize_ips.py run).
    """
    conn = get_conn()
    if category_id is None:
        conn.execute(
            "UPDATE ip_metadata SET url_category_id = NULL, url_category_source = NULL, "
            "url_category_checked_at = NULL WHERE ip = ?",
            (ip,),
        )
    else:
        conn.execute(
            "UPDATE ip_metadata SET url_category_id = ?, url_category_source = 'manual' WHERE ip = ?",
            (category_id, ip),
        )
    conn.commit()
    conn.close()
```

Extend `_ip_metadata()`'s SELECT to also fetch the two new fields used by `_url_category_fields`. Find the existing query:

```python
    rows = conn.execute(
        "SELECT ip, country, asn, org, domain, threat_level, is_known_good, switch_port, os_name, device_type FROM ip_metadata"
    ).fetchall()
```

Change to:

```python
    rows = conn.execute(
        "SELECT ip, country, asn, org, domain, threat_level, is_known_good, switch_port, os_name, device_type, "
        "url_category_id, url_category_source FROM ip_metadata"
    ).fetchall()
```

And extend the dict built per row (find where the 10 columns are zipped into a dict, e.g. `os_name`/`device_type` keys) to also include:

```python
            "url_category_id": r[10],
            "url_category_source": r[11],
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/webapp && python3 test_url_categories.py`
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add vm/webapp/db.py vm/webapp/test_url_categories.py
git commit -m "feat: add URL category lookups, ip_detail, and manual override to db.py"
```

---

## Task 5: db.py — sources_status()

**Files:**
- Modify: `vm/webapp/db.py`
- Test: `vm/webapp/test_sources_status.py`

- [ ] **Step 1: Write the failing test**

```python
# vm/webapp/test_sources_status.py
import os
import sqlite3
import tempfile
import time
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent.parent / "importer" / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

now = int(time.time())

conn = db.get_conn()
# ok, recent -> "ok"
conn.execute(
    "INSERT INTO feed_status (name, label, last_run, last_success, record_count, status, message, interval_seconds) "
    "VALUES ('tranco', 'Tranco Top-Domains', ?, ?, 1000000, 'ok', NULL, 86400)",
    (now, now),
)
# ok, but stale (last_success older than 2x interval) -> "stale"
conn.execute(
    "INSERT INTO feed_status (name, label, last_run, last_success, record_count, status, message, interval_seconds) "
    "VALUES ('threat_intel', 'FireHOL Threat-Feeds', ?, ?, 50000, 'ok', NULL, 86400)",
    (now, now - 3 * 86400),
)
# error -> "error" regardless of last_success age
conn.execute(
    "INSERT INTO feed_status (name, label, last_run, last_success, record_count, status, message, interval_seconds) "
    "VALUES ('ut1_categories', 'UT1 Categories', ?, ?, NULL, 'error', 'timeout', 86400)",
    (now, now - 3 * 86400),
)
conn.commit()
conn.close()

sources = db.sources_status()
by_name = {s["name"]: s for s in sources}

assert by_name["tranco"]["status"] == "ok", by_name["tranco"]
assert by_name["threat_intel"]["status"] == "stale", by_name["threat_intel"]
assert by_name["ut1_categories"]["status"] == "error", by_name["ut1_categories"]
assert by_name["ut1_categories"]["message"] == "timeout"

# synthetic geoip row appended
assert by_name["geoip"]["label"] == "GeoIP-Datenbank"
assert by_name["geoip"]["record_count"] is None
assert by_name["geoip"]["interval_seconds"] is None
assert by_name["geoip"]["status"] in ("static", "error")  # "error" if mmdb file missing in test env

os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/webapp && python3 test_sources_status.py`
Expected: `AttributeError: module 'db' has no attribute 'sources_status'`

- [ ] **Step 3: Write the implementation**

In `vm/webapp/db.py`, add near the GeoIP path used elsewhere (`capture_filter.py` uses `/opt/netwatch/importer/GeoLite2-Country.mmdb`):

```python
GEOIP_DB_PATH_WEBAPP = Path("/opt/netwatch/importer/GeoLite2-Country.mmdb")
```

(`Path` is already imported in `db.py` — confirm at top; if not, add `from pathlib import Path`.)

Add the function:

```python
def sources_status():
    """Return feed_status rows (computed status) plus a synthetic GeoIP row, for /sources."""
    conn = get_conn()
    rows = conn.execute(
        "SELECT name, label, last_run, last_success, record_count, status, message, interval_seconds "
        "FROM feed_status ORDER BY name"
    ).fetchall()
    conn.close()

    now = int(time.time())
    result = []
    for r in rows:
        name, label, last_run, last_success, record_count, status, message, interval_seconds = r
        if status == "error":
            computed = "error"
        elif last_success is not None and interval_seconds and (now - last_success) > 2 * interval_seconds:
            computed = "stale"
        else:
            computed = "ok"
        result.append({
            "name": name, "label": label, "last_run": last_run, "last_success": last_success,
            "record_count": record_count, "status": computed, "message": message,
            "interval_seconds": interval_seconds,
        })

    if GEOIP_DB_PATH_WEBAPP.exists():
        geoip_status = "static"
        geoip_mtime = int(GEOIP_DB_PATH_WEBAPP.stat().st_mtime)
    else:
        geoip_status = "error"
        geoip_mtime = None
    result.append({
        "name": "geoip", "label": "GeoIP-Datenbank", "last_run": None, "last_success": geoip_mtime,
        "record_count": None, "status": geoip_status, "message": None, "interval_seconds": None,
    })
    return result
```

`time` must be imported at the top of `db.py` — check for `import time` and add it if missing.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/webapp && python3 test_sources_status.py`
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add vm/webapp/db.py vm/webapp/test_sources_status.py
git commit -m "feat: add sources_status() for /sources feed-health page"
```

---

## Task 6: db.py — propagate category fields into graph/topology/targets

**Files:**
- Modify: `vm/webapp/db.py`
- Test: `vm/webapp/test_graph_url_categories.py`

- [ ] **Step 1: Write the failing test**

```python
# vm/webapp/test_graph_url_categories.py
import os
import sqlite3
import tempfile
import time
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent.parent / "importer" / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())

now = int(time.time())
# external IP, classified as Cloud/CDN/Hosting (17)
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, url_category_id, url_category_source) "
    "VALUES ('1.2.3.4', 'US', 13335, 'Cloudflare', 'example.com', 0, 0, 17, 'cloud_org')"
)
conn.execute(
    "INSERT INTO flows (first_seen, last_seen, proto, src_ip, src_port, dst_ip, dst_port, packets, bytes, src_file) "
    "VALUES (?, ?, 'tcp', '192.168.10.50', 1234, '1.2.3.4', 443, 10, 5000, 'test')",
    (now - 60, now),
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

# graph_data: external node carries category fields
g = db.graph_data(now - 3600, now)
node = next(n for n in g["nodes"] if n["id"] == "1.2.3.4")
assert node["url_category_id"] == 17, node
assert node["url_category_name"] == "Cloud / CDN / Hosting", node
assert node["url_category_color"] == "#94a3b8", node

# internal_graph_data: LAN nodes get Uncategorized defaults, no KeyError
gi = db.internal_graph_data(now - 3600, now)
for node in gi["nodes"]:
    assert node["url_category_id"] is None
    assert node["url_category_name"] == "Uncategorized"

# topology_data: device node carries category fields
topo = db.topology_data()
dev = next((n for n in topo["nodes"] if n["id"] == "1.2.3.4"), None)
if dev is not None:
    assert dev["url_category_name"] == "Cloud / CDN / Hosting", dev

# external_targets: row carries category fields
targets = db.external_targets(now - 3600, now)
t = next(x for x in targets["targets"] if x["ip"] == "1.2.3.4")
assert t["url_category_id"] == 17, t
assert t["url_category_name"] == "Cloud / CDN / Hosting", t

os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/webapp && python3 test_graph_url_categories.py`
Expected: `KeyError: 'url_category_id'`

- [ ] **Step 3: Write the implementation**

In `vm/webapp/db.py`:

**`graph_data()`**: near the top of the function (after `metadata = _ip_metadata(conn)` or equivalent), add:

```python
    url_cats = _url_categories(conn)
```

In the node-dict construction (the dict currently containing `id, label, bytes, country, threat_level, is_known_good, is_lan`), add:

```python
            **_url_category_fields(metadata.get(node_ip, {}), url_cats),
```

(use whatever the loop variable for the IP is — match the existing variable name used to index `metadata` in that loop, e.g. `ip` or `node_ip`).

**`internal_graph_data()`**: in the node-dict construction (currently hardcoding `"threat_level": 0, "is_known_good": 0`), add:

```python
            **_url_category_fields({}, {}),
```

This evaluates to the `UNCATEGORIZED` defaults (`url_category_id: None, url_category_name: "Uncategorized", url_category_color: "#475569"`) since `_url_category_fields` falls back to `UNCATEGORIZED` when `meta` is empty.

**`topology_data()`**: near the top, add:

```python
    metadata = _ip_metadata(conn)
    url_cats = _url_categories(conn)
```

(if `metadata` isn't already fetched in this function). For both the gateway node and each device node dict, merge in:

```python
            **_url_category_fields(metadata.get(ip, {}), url_cats),
```

using the IP variable in scope for that node.

**`external_targets()`**: near the top, add:

```python
    url_cats = _url_categories(conn)
```

In the per-row dict-building loop (where `d.update(...)` is called with metadata fields), add:

```python
        d.update(_url_category_fields(meta, url_cats))
```

where `meta` is the `ip_metadata` dict for that row's IP (already looked up for the existing `country`/`org`/etc. fields).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/webapp && python3 test_graph_url_categories.py`
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add vm/webapp/db.py vm/webapp/test_graph_url_categories.py
git commit -m "feat: surface url_category fields on graph, topology, and targets data"
```

---

## Task 7: main.py — new API endpoints + /sources route

**Files:**
- Modify: `vm/webapp/main.py`
- Test: `vm/webapp/test_main_url_category_api.py`

- [ ] **Step 1: Write the failing test**

```python
# vm/webapp/test_main_url_category_api.py
import os
import sqlite3
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent.parent / "importer" / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good) "
    "VALUES ('1.2.3.4', 'US', 13335, 'Cloudflare', 'example.com', 0, 0)"
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path
os.chdir(Path(__file__).parent)

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

# GET /api/url-categories
r = client.get("/api/url-categories")
assert r.status_code == 200
cats = r.json()
assert cats[0] == {"id": None, "name": "Uncategorized", "color": "#475569"}
assert len(cats) == 19

# GET /api/devices/{ip} for known IP
r = client.get("/api/devices/1.2.3.4")
assert r.status_code == 200
detail = r.json()
assert detail["ip"] == "1.2.3.4"
assert detail["url_category_name"] == "Uncategorized"

# GET /api/devices/{ip} for unknown IP -> 404
r = client.get("/api/devices/9.9.9.9")
assert r.status_code == 404

# POST /api/devices/{ip}/url-category -> manual override
r = client.post("/api/devices/1.2.3.4/url-category", json={"category_id": 2})
assert r.status_code == 200
r = client.get("/api/devices/1.2.3.4")
detail = r.json()
assert detail["url_category_id"] == 2
assert detail["url_category_source"] == "manual"

# POST with category_id null clears override
r = client.post("/api/devices/1.2.3.4/url-category", json={"category_id": None})
assert r.status_code == 200
r = client.get("/api/devices/1.2.3.4")
detail = r.json()
assert detail["url_category_id"] is None

# GET /api/sources
r = client.get("/api/sources")
assert r.status_code == 200
sources = r.json()
assert any(s["name"] == "geoip" for s in sources)

# GET /sources page
r = client.get("/sources")
assert r.status_code == 200
assert "text/html" in r.headers["content-type"]

os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/webapp && python3 test_main_url_category_api.py`
Expected: `AssertionError` on `/api/url-categories` returning 404 (route doesn't exist)

- [ ] **Step 3: Write the implementation**

In `vm/webapp/main.py`, alongside the existing `class DeviceCategoryUpdate(BaseModel)` / `POST /api/devices/{ip}/category` block, add:

```python
@app.get("/api/url-categories")
def api_url_categories():
    return db.list_url_categories()


class UrlCategoryUpdate(BaseModel):
    category_id: int | None = None


@app.post("/api/devices/{ip}/url-category")
def api_set_url_category(ip: str, body: UrlCategoryUpdate):
    db.set_url_category(ip, body.category_id)
    return {"ok": True}


@app.get("/api/devices/{ip}")
def api_device_detail(ip: str):
    detail = db.ip_detail(ip)
    if detail is None:
        raise HTTPException(status_code=404, detail="Unknown IP")
    return detail


@app.get("/api/sources")
def api_sources():
    return db.sources_status()


@app.get("/sources", response_class=HTMLResponse)
def sources_page(request: Request):
    return templates.TemplateResponse(request, "sources.html", {})
```

`HTTPException` must be imported — check the existing `from fastapi import ...` line at the top of `main.py` and add `HTTPException` if it's not already there (FastAPI's `APIRouter`/`FastAPI` setups commonly already import `Request`, `HTTPException` for other routes — verify before adding a duplicate import).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/webapp && python3 test_main_url_category_api.py`
Expected: `OK`

(Note: this test will fail at the `/sources` page check until Task 14 creates `sources.html` — running it after Task 7 alone is expected to fail only on that last assertion. If so, temporarily comment out the `/sources` page check, confirm the rest passes, then re-enable it as part of Task 14's test run.)

- [ ] **Step 5: Commit**

```bash
git add vm/webapp/main.py vm/webapp/test_main_url_category_api.py
git commit -m "feat: add URL category + sources API endpoints"
```

---

## Task 8: categorize_ips.py — UT1 / cloud-org / Cloudflare classification

**Files:**
- Create: `vm/importer/categorize_ips.py`
- Test: `vm/importer/test_categorize_ips.py`

- [ ] **Step 1: Write the failing test**

```python
# vm/importer/test_categorize_ips.py
import os
import sqlite3
import tempfile
import time
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())

import categorization_schema as cs
cs.ensure_categorization_schema(conn)

now = int(time.time())

# 1) UT1 match via parent-domain walk: domain_category_map has "facebook.com" -> Social Media (2)
conn.execute(
    "INSERT INTO domain_category_map (domain, category_id, source, updated_at) VALUES ('facebook.com', 2, 'ut1', ?)",
    (now,),
)
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at) "
    "VALUES ('1.1.1.1', 'US', 1, 'Meta', 'static.facebook.com', 0, 0, ?)",
    (now,),
)

# 2) Cloud-org heuristic: org contains "Amazon", no UT1 match
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at) "
    "VALUES ('2.2.2.2', 'US', 2, 'Amazon.com Inc', 'unrelated.example', 0, 0, ?)",
    (now,),
)

# 3) Manual override: must NOT be touched
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at, "
    "url_category_id, url_category_source) VALUES ('3.3.3.3', 'US', 3, 'Acme', 'facebook.com', 0, 0, ?, 5, 'manual')",
    (now,),
)

# 4) No match at all, no domain -> stays Uncategorized
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at) "
    "VALUES ('4.4.4.4', 'DE', 4, 'Some Hoster', NULL, 0, 0, ?)",
    (now,),
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path
os.environ.pop("CLOUDFLARE_RADAR_TOKEN", None)  # ensure step 3 is skipped in test

import categorize_ips

categorize_ips.main()

conn = sqlite3.connect(db_path)
row = conn.execute("SELECT url_category_id, url_category_source FROM ip_metadata WHERE ip = '1.1.1.1'").fetchone()
assert row == (2, "ut1"), row

row = conn.execute("SELECT url_category_id, url_category_source FROM ip_metadata WHERE ip = '2.2.2.2'").fetchone()
assert row == (17, "cloud_org"), row

row = conn.execute("SELECT url_category_id, url_category_source FROM ip_metadata WHERE ip = '3.3.3.3'").fetchone()
assert row == (5, "manual"), row  # untouched

row = conn.execute("SELECT url_category_id, url_category_source FROM ip_metadata WHERE ip = '4.4.4.4'").fetchone()
assert row == (None, None), row

status = conn.execute("SELECT status FROM feed_status WHERE name = 'categorize_ips'").fetchone()
assert status == ("ok",), status

conn.close()
os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/importer && python3 test_categorize_ips.py`
Expected: `ModuleNotFoundError: No module named 'categorize_ips'`

- [ ] **Step 3: Write the implementation**

```python
# vm/importer/categorize_ips.py
"""Auto-classify ip_metadata rows into URL/IP categories (UT1, cloud-org, Cloudflare Radar).

Runs every 5 minutes via analytics.py. Rows with url_category_source = 'manual'
are never modified.
"""
import os
import sqlite3
import time
import urllib.request
import urllib.error
import json
from pathlib import Path

from categorization_schema import ensure_categorization_schema
import feed_status

DB_PATH = os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db")

# Cloud/CDN/Hosting (17) heuristic: case-insensitive substring match on ip_metadata.org
CLOUD_ORG_KEYWORDS = [
    "amazon", "google", "microsoft", "azure", "cloudflare", "akamai",
    "fastly", "ovh", "hetzner", "digitalocean", "oracle cloud", "alibaba",
]
CLOUD_ORG_CATEGORY_ID = 17

CLOUDFLARE_RADAR_TOKEN = os.environ.get("CLOUDFLARE_RADAR_TOKEN")
CLOUDFLARE_MAX_PER_RUN = 25
CLOUDFLARE_RECHECK_SECONDS = 7 * 86400

# Best-effort mapping from Cloudflare Radar category names to url_categories.id.
# Refine against real API responses during rollout.
CLOUDFLARE_CATEGORY_MAP = {
    "Social Networks": 2,
    "Streaming Media": 3,
    "Video Streaming": 3,
    "Online Gaming": 4,
    "Gambling": 5,
    "Adult": 6,
    "Pornography": 6,
    "Online Shopping": 7,
    "E-Commerce": 7,
    "News": 8,
    "File Sharing": 9,
    "Malware": 10,
    "Phishing": 10,
    "Proxy/VPN": 11,
    "VPN": 11,
    "Finance": 12,
    "Banking": 12,
    "Education": 13,
    "Job Search": 14,
    "Dating": 15,
    "Webmail": 16,
    "Email": 16,
    "Cloud Hosting": 17,
    "Religion": 18,
}


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def parent_domains(domain):
    """Yield domain, then each parent (e.g. 'a.b.example.com' -> that, 'b.example.com', 'example.com', 'com')."""
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        yield ".".join(parts[i:])


def match_ut1(conn, domain):
    """Return category_id from domain_category_map for domain or any parent domain, else None."""
    if not domain:
        return None
    for candidate in parent_domains(domain):
        row = conn.execute(
            "SELECT category_id FROM domain_category_map WHERE domain = ?", (candidate,)
        ).fetchone()
        if row:
            return row[0]
    return None


def match_cloud_org(org):
    """Return CLOUD_ORG_CATEGORY_ID if org matches a known cloud/CDN provider, else None."""
    if not org:
        return None
    org_lower = org.lower()
    for keyword in CLOUD_ORG_KEYWORDS:
        if keyword in org_lower:
            return CLOUD_ORG_CATEGORY_ID
    return None


def cloudflare_lookup(domain):
    """Query Cloudflare Radar for a domain's category. Returns category_id or None.

    Returns None on any error (logged, not raised) or if no category maps.
    """
    url = f"https://api.cloudflare.com/client/v4/radar/ranking/domain/{domain}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {CLOUDFLARE_RADAR_TOKEN}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, TimeoutError) as e:
        print(f"Cloudflare Radar lookup failed for {domain}: {e}")
        return None

    categories = data.get("result", {}).get("categories") or []
    if not categories:
        return None
    name = categories[0].get("name")
    return CLOUDFLARE_CATEGORY_MAP.get(name)


def main():
    conn = get_db_connection()
    ensure_categorization_schema(conn)
    conn.commit()

    now = int(time.time())

    rows = conn.execute(
        "SELECT ip, domain, org, url_category_id, url_category_checked_at, updated_at "
        "FROM ip_metadata "
        "WHERE url_category_source IS NULL OR url_category_source != 'manual' "
        "ORDER BY updated_at DESC"
    ).fetchall()

    cloudflare_lookups_done = 0
    updated = 0

    for ip, domain, org, cat_id, checked_at, _updated_at in rows:
        new_cat_id = None
        new_source = None

        ut1_cat = match_ut1(conn, domain)
        if ut1_cat is not None:
            new_cat_id, new_source = ut1_cat, "ut1"
        else:
            cloud_cat = match_cloud_org(org)
            if cloud_cat is not None:
                new_cat_id, new_source = cloud_cat, "cloud_org"

        if new_cat_id is not None:
            conn.execute(
                "UPDATE ip_metadata SET url_category_id = ?, url_category_source = ? WHERE ip = ?",
                (new_cat_id, new_source, ip),
            )
            updated += 1
            continue

        # Step 3: Cloudflare Radar (best-effort, capped, only for still-unclassified rows)
        if (
            CLOUDFLARE_RADAR_TOKEN
            and domain
            and cat_id is None
            and cloudflare_lookups_done < CLOUDFLARE_MAX_PER_RUN
            and (checked_at is None or (now - checked_at) > CLOUDFLARE_RECHECK_SECONDS)
        ):
            cf_cat = cloudflare_lookup(domain)
            cloudflare_lookups_done += 1
            if cf_cat is not None:
                conn.execute(
                    "UPDATE ip_metadata SET url_category_id = ?, url_category_source = 'cloudflare', "
                    "url_category_checked_at = ? WHERE ip = ?",
                    (cf_cat, now, ip),
                )
                updated += 1
            else:
                conn.execute(
                    "UPDATE ip_metadata SET url_category_checked_at = ? WHERE ip = ?",
                    (now, ip),
                )

    feed_status.record_feed_status(conn, "categorize_ips", "IP/Domain Categorization", updated, "ok", None, 300, now=now)
    conn.commit()
    conn.close()
    print(f"categorize_ips: updated {updated} rows ({cloudflare_lookups_done} Cloudflare lookups)")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/importer && python3 test_categorize_ips.py`
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add vm/importer/categorize_ips.py vm/importer/test_categorize_ips.py
git commit -m "feat: add categorize_ips.py (UT1 / cloud-org / Cloudflare Radar classification)"
```

---

## Task 9: update_category_feed.py — daily UT1 blacklist sync

**Files:**
- Create: `vm/importer/update_category_feed.py`
- Test: `vm/importer/test_update_category_feed.py`

- [ ] **Step 1: Write the failing test**

```python
# vm/importer/test_update_category_feed.py
import io
import os
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path

os.environ["NETWATCH_DB"] = "/tmp/_unused_for_parse_test.db"  # not used by parse_tar_bytes

import update_category_feed as ucf

# Build an in-memory UT1-style tar.gz: one mapped folder, one unmapped folder.
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tar:
    def add_file(name, content):
        data = content.encode("utf-8")
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    add_file("social_networks/domains", "facebook.com\n# comment\n\ntwitter.com\n")
    add_file("totally_unknown_folder/domains", "foo.com\n")

tar_bytes = buf.getvalue()

mapping = ucf.parse_tar_bytes(tar_bytes)
assert mapping == {"facebook.com": 2, "twitter.com": 2}, mapping  # Social Media = 2
assert "foo.com" not in mapping

# Now test update_db against a real temp DB
fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.close()

os.environ["NETWATCH_DB"] = db_path
import importlib
importlib.reload(ucf)

ucf.update_db(mapping)

conn = sqlite3.connect(db_path)
rows = dict(conn.execute("SELECT domain, category_id FROM domain_category_map WHERE source = 'ut1'").fetchall())
assert rows == {"facebook.com": 2, "twitter.com": 2}, rows

status = conn.execute("SELECT status, record_count FROM feed_status WHERE name = 'ut1_categories'").fetchone()
assert status == ("ok", 2), status

conn.close()
os.unlink(db_path)
print("OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vm/importer && python3 test_update_category_feed.py`
Expected: `ModuleNotFoundError: No module named 'update_category_feed'`

- [ ] **Step 3: Write the implementation**

```python
# vm/importer/update_category_feed.py
#!/usr/bin/env python3
"""Download the UT1 (Université Toulouse 1 Capitole) blacklist and populate
domain_category_map. Run daily via netwatch-ut1.timer.
"""
import io
import os
import sqlite3
import tarfile
import time
import urllib.request

from categorization_schema import ensure_categorization_schema
import feed_status

DB_PATH = os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db")
UT1_URL = "https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz"

# UT1 squidGuard folder name -> url_categories.id.
# Folders not listed here are skipped. Cloud/CDN/Hosting (17) is never
# populated from UT1 (see categorize_ips.py's cloud-org heuristic instead).
UT1_CATEGORY_MAP = {
    "publicite": 1, "redirector": 1,
    "social_networks": 2, "chat": 2,
    "audio_video": 3, "radio": 3, "webradio": 3, "manga": 3,
    "games": 4,
    "gambling": 5, "arjel": 5,
    "adult": 6, "mixed_adult": 6, "lingerie": 6,
    "shopping": 7,
    "press": 8, "fakenews": 8, "celebrity": 8,
    "filehosting": 9, "download": 9, "warez": 9,
    "malware": 10, "phishing": 10, "hacking": 10, "ddos": 10,
    "dangerous_material": 10, "stalkerware": 10,
    "vpn": 11, "proxy": 11, "strict_redirector": 11, "doh": 11,
    "bank": 12, "finance": 12,
    "education": 13, "examen_resultats": 13,
    "jobsearch": 14,
    "dating": 15,
    "webmail": 16,
    "associations_religieuses": 18, "sect": 18,
}


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def parse_tar_bytes(data):
    """Parse a UT1 blacklists.tar.gz byte string into {domain: category_id}.

    Each category is a top-level folder containing a `domains` file
    (one domain per line, '#'-prefixed lines and blanks ignored).
    Folders not present in UT1_CATEGORY_MAP are skipped.
    """
    result = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            parts = member.name.split("/")
            if len(parts) < 2 or parts[-1] != "domains":
                continue
            folder = parts[-2]
            category_id = UT1_CATEGORY_MAP.get(folder)
            if category_id is None:
                continue
            f = tar.extractfile(member)
            if f is None:
                continue
            for line in f.read().decode("utf-8", errors="ignore").splitlines():
                domain = line.strip()
                if not domain or domain.startswith("#"):
                    continue
                result[domain] = category_id
    return result


def download_and_parse():
    req = urllib.request.Request(UT1_URL, headers={"User-Agent": "netwatch/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read()
    return parse_tar_bytes(data)


def update_db(mapping):
    conn = get_db_connection()
    ensure_categorization_schema(conn)
    now = int(time.time())
    conn.execute("DELETE FROM domain_category_map WHERE source = 'ut1'")
    conn.executemany(
        "INSERT INTO domain_category_map (domain, category_id, source, updated_at) VALUES (?, ?, 'ut1', ?)",
        [(domain, cat_id, now) for domain, cat_id in mapping.items()],
    )
    feed_status.record_feed_status(conn, "ut1_categories", "UT1 Categories", len(mapping), "ok", None, 86400, now=now)
    conn.commit()
    conn.close()


def main():
    try:
        mapping = download_and_parse()
    except Exception as e:
        conn = get_db_connection()
        ensure_categorization_schema(conn)
        feed_status.record_feed_status(conn, "ut1_categories", "UT1 Categories", None, "error", str(e), 86400)
        conn.commit()
        conn.close()
        print(f"UT1 category feed update failed: {e}")
        return

    update_db(mapping)
    print(f"Updated domain_category_map with {len(mapping)} UT1 domain mappings.")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vm/importer && python3 test_update_category_feed.py`
Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add vm/importer/update_category_feed.py vm/importer/test_update_category_feed.py
git commit -m "feat: add daily UT1 category-feed sync"
```

---

## Task 10: Wire categorize_ips + feed_status into existing importer scripts

**Files:**
- Modify: `vm/importer/analytics.py:6-7,126-135`
- Modify: `vm/importer/update_tranco.py`
- Modify: `vm/importer/update_threat_intel.py`
- Modify: `vm/importer/snmp_mapper.py`
- Modify: `vm/importer/cyberpulse_mapper.py`

No new test file — covered by existing test scripts plus a quick manual run. Each change is additive and follows an already-tested helper (`feed_status.record_feed_status`, `ensure_categorization_schema`, both covered by Tasks 1 and 3).

- [ ] **Step 1: analytics.py — call categorize_ips.main()**

In `vm/importer/analytics.py`, add the import alongside the existing ones (line 6-7):

```python
import snmp_mapper
import cyberpulse_mapper
import categorize_ips
```

In `main()`, add a third try/except block following the same pattern as `snmp_mapper`/`cyberpulse_mapper` (after line 135):

```python
    try:
        snmp_mapper.main()
    except Exception as e:
        print(f"SNMP mapper failed: {e}")

    try:
        cyberpulse_mapper.main()
    except Exception as e:
        print(f"Cyberpulse mapper failed: {e}")

    try:
        categorize_ips.main()
    except Exception as e:
        print(f"IP categorization failed: {e}")
```

- [ ] **Step 2: update_tranco.py — record feed status**

Add imports near the top (after `import zipfile`):

```python
from categorization_schema import ensure_categorization_schema
import feed_status
```

In `update_db(domains)`, immediately before the existing `conn.commit()`:

```python
    ensure_categorization_schema(conn)
    feed_status.record_feed_status(conn, "tranco", "Tranco Top-Domains", len(domains), "ok", None, 86400)
    conn.commit()
```

- [ ] **Step 3: update_threat_intel.py — record feed status**

Add imports near the top (after `from pathlib import Path`):

```python
from categorization_schema import ensure_categorization_schema
import feed_status
```

In `main()`, immediately before the existing `conn.commit()`:

```python
    ensure_categorization_schema(conn)
    feed_status.record_feed_status(conn, "threat_intel", "FireHOL Threat-Feeds", len(rows), "ok", None, 86400)
    conn.commit()
```

- [ ] **Step 4: snmp_mapper.py — record feed status**

Add imports near the top (after `from pathlib import Path`):

```python
from categorization_schema import ensure_categorization_schema
import feed_status
```

In `main()`, immediately before the existing `conn.commit()` (success path, after the `conn = sqlite3.connect(DB_PATH)` / update loop):

```python
    ensure_categorization_schema(conn)
    feed_status.record_feed_status(conn, "snmp_mapper", "SNMP Switch-Port Mapping", updates, "ok", None, 300)
    conn.commit()
```

- [ ] **Step 5: cyberpulse_mapper.py — record feed status**

Add imports near the top (after `from pathlib import Path`):

```python
from categorization_schema import ensure_categorization_schema
import feed_status
```

In `main()`, immediately before the existing `conn.commit()` (success path):

```python
    ensure_categorization_schema(conn)
    feed_status.record_feed_status(conn, "cyberpulse", "Cyberpulse OS/Device-Type Sync", updates, "ok", None, 300)
    conn.commit()
```

- [ ] **Step 6: Run existing tests to confirm nothing broke**

Run: `cd vm/importer && python3 test_categorization_schema.py && python3 test_feed_status.py && python3 test_categorize_ips.py && python3 test_import_flows_categorization.py`
Expected: `OK` printed four times

- [ ] **Step 7: Commit**

```bash
git add vm/importer/analytics.py vm/importer/update_tranco.py vm/importer/update_threat_intel.py vm/importer/snmp_mapper.py vm/importer/cyberpulse_mapper.py
git commit -m "feat: record feed_status from existing importer jobs, run categorize_ips every 5min"
```

---

## Task 11: Systemd units for UT1 timer + Cloudflare token env

**Files:**
- Create: `vm/systemd/netwatch-ut1.service`
- Create: `vm/systemd/netwatch-ut1.timer`
- Modify: `vm/systemd/netwatch-analytics.service`

- [ ] **Step 1: Create netwatch-ut1.service**

Modeled on `vm/systemd/netwatch-threat.service`:

```ini
# vm/systemd/netwatch-ut1.service
[Unit]
Description=netwatch UT1 Category Feed Updater
After=network.target

[Service]
Type=oneshot
User=netwatch
Group=netwatch
ExecStart=/opt/netwatch/venv/bin/python /opt/netwatch/importer/update_category_feed.py
StandardOutput=journal
StandardError=journal
Environment=NETWATCH_DB=/var/lib/netwatch/flows.db
```

- [ ] **Step 2: Create netwatch-ut1.timer**

Modeled on `vm/systemd/netwatch-threat.timer`:

```ini
# vm/systemd/netwatch-ut1.timer
[Unit]
Description=Daily update of UT1 domain category feed

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

- [ ] **Step 3: Add optional Cloudflare token env file to netwatch-analytics.service**

In `vm/systemd/netwatch-analytics.service`, add an `EnvironmentFile` line to `[Service]` (the leading `-` makes it optional — the service still starts if the file doesn't exist):

```ini
[Unit]
Description=Netwatch Background Analytics (Port Scans, Auto-Discovery)

[Service]
Type=oneshot
User=netwatch
Group=netwatch
WorkingDirectory=/opt/netwatch/importer
Environment="NETWATCH_DB=/var/lib/netwatch/flows.db"
EnvironmentFile=-/etc/netwatch/cloudflare.env
ExecStart=/opt/netwatch/venv/bin/python /opt/netwatch/importer/analytics.py
```

**IMPORTANT — security:** Do NOT create `/etc/netwatch/cloudflare.env` in this repo. That file is created once, manually, on the host (outside git) with contents:

```
CLOUDFLARE_RADAR_TOKEN=<the real token>
```

The actual token value must never be committed.

- [ ] **Step 4: Commit**

```bash
git add vm/systemd/netwatch-ut1.service vm/systemd/netwatch-ut1.timer vm/systemd/netwatch-analytics.service
git commit -m "feat: add daily UT1 timer, optional Cloudflare Radar token env for analytics"
```

---

## Task 12: client.html — IP/Host info card with category override

**Files:**
- Modify: `vm/webapp/templates/client.html`

- [ ] **Step 1: Add the info card markup**

In `vm/webapp/templates/client.html`, insert a new card as the first child of `<main class="flex-1 overflow-y-auto p-4">` (the existing line 58), immediately before the `.space-y-4` wrapper div (existing line 59):

```html
  <main class="flex-1 overflow-y-auto p-4">
    <div class="w-[80%] max-w-[95%] mx-auto mb-4">
      <div id="info-card" class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4 hidden">
        <div class="flex flex-wrap items-center gap-4">
          <div>
            <div class="text-lg font-bold text-white" id="info-ip"></div>
            <div class="text-sm text-slate-400" id="info-domain"></div>
          </div>
          <div class="text-sm text-slate-300" id="info-geo"></div>
          <div class="ml-auto flex items-center gap-3 flex-wrap">
            <label class="flex items-center gap-2 text-sm cursor-pointer text-slate-300">
              <input type="checkbox" id="info-known-good" class="rounded bg-slate-800 border-slate-600 text-emerald-500 focus:ring-emerald-500">
              ✅ Known Good
            </label>
            <div class="flex items-center gap-2">
              <select id="info-category" class="bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600">
                <option value="">Lade Kategorien...</option>
              </select>
              <span id="info-category-source" class="text-xs text-slate-500"></span>
            </div>
          </div>
        </div>
      </div>
    </div>
    <div class="w-[80%] max-w-[95%] mx-auto space-y-4">
```

(The existing `</div></div><!-- /80% wrapper -->` at the end of `<main>` still closes only the second wrapper — the new card's wrapper div is closed inline above, so no other closing tags need to change.)

- [ ] **Step 2: Add JS to load categories, populate the card, and wire toggles**

In the `<script>` block, add these functions near `loadDevices`/`loadData`:

```javascript
let urlCategories = [];

async function loadUrlCategories() {
  const res = await fetch('/api/url-categories');
  urlCategories = await res.json();
  const select = document.getElementById('info-category');
  select.innerHTML = urlCategories.map(c => `<option value="${c.id ?? ''}">${c.name}</option>`).join('');
}

function getFlagEmoji(countryCode) {
  if (!countryCode) return '';
  const codePoints = countryCode.toUpperCase().split('').map(char => 127397 + char.charCodeAt());
  return String.fromCodePoint(...codePoints);
}

async function loadInfoCard(ip) {
  const card = document.getElementById('info-card');
  if (!ip) { card.classList.add('hidden'); return; }

  let detail;
  try {
    const res = await fetch(`/api/devices/${ip}`);
    if (!res.ok) { card.classList.add('hidden'); return; }
    detail = await res.json();
  } catch (e) {
    card.classList.add('hidden');
    return;
  }

  card.classList.remove('hidden');
  document.getElementById('info-ip').textContent = detail.ip;
  document.getElementById('info-domain').textContent = detail.domain || '';
  const flag = getFlagEmoji(detail.country);
  const org = detail.org ? ` · ${detail.org}` : '';
  document.getElementById('info-geo').textContent = `${flag} ${detail.country || '?'}${org}`;

  const knownGood = document.getElementById('info-known-good');
  knownGood.checked = !!detail.is_known_good;
  knownGood.onchange = async () => {
    await fetch(`/api/targets/${ip}/known-good`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ is_known_good: knownGood.checked ? 1 : 0 })
    });
  };

  const catSelect = document.getElementById('info-category');
  catSelect.value = detail.url_category_id ?? '';
  const sourceLabel = document.getElementById('info-category-source');
  sourceLabel.textContent = detail.url_category_source === 'manual' ? '(manuell)'
    : detail.url_category_id !== null ? '(auto)' : '';

  catSelect.onchange = async () => {
    const value = catSelect.value === '' ? null : parseInt(catSelect.value, 10);
    await fetch(`/api/devices/${ip}/url-category`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ category_id: value })
    });
    loadInfoCard(ip);
  };
}
```

- [ ] **Step 3: Wire into the device-select listener and initial load**

Replace the existing device-select listener and initial load:

```javascript
document.getElementById('device-select').addEventListener('change', loadData);
document.getElementById('range').addEventListener('change', loadData);
document.getElementById('refresh').addEventListener('click', loadData);

loadDevices().then(loadData);
```

with:

```javascript
document.getElementById('device-select').addEventListener('change', () => {
  loadData();
  loadInfoCard(document.getElementById('device-select').value);
});
document.getElementById('range').addEventListener('change', loadData);
document.getElementById('refresh').addEventListener('click', loadData);

loadUrlCategories();
loadDevices().then(() => {
  loadData();
  loadInfoCard(document.getElementById('device-select').value);
});
```

- [ ] **Step 4: Manual verification**

Start the webapp (`cd vm/webapp && uvicorn main:app --reload`, or however it's normally run locally) and open `/client?ip=<a known external IP>`. Confirm:
- The info card shows IP, domain, country flag, org.
- "Known Good" toggle reflects and updates `ip_metadata.is_known_good`.
- Category dropdown shows "Uncategorized" (or current category), `(auto)`/`(manuell)` label updates after selecting a category.

- [ ] **Step 5: Commit**

```bash
git add vm/webapp/templates/client.html
git commit -m "feat: add IP/host info card with category override to /client"
```

---

## Task 13: targets.html — category column + filter

**Files:**
- Modify: `vm/webapp/templates/targets.html`

- [ ] **Step 1: Add the "Kategorie" column header and bump colspan**

In the `<thead>` (existing lines 86-94), insert a new `<th>` between "Flows" and "Known Good":

```html
        <thead class="bg-slate-800/80 text-slate-300 text-xs uppercase tracking-wider">
          <tr>
            <th class="text-left px-6 py-3">Domain / IP</th>
            <th class="text-left px-6 py-3">Land</th>
            <th class="text-right px-6 py-3">Traffic</th>
            <th class="text-right px-6 py-3">Flows</th>
            <th class="text-center px-6 py-3">Kategorie</th>
            <th class="text-center px-6 py-3 w-32">Known Good</th>
          </tr>
        </thead>
```

Update every `colspan="5"` in this file (the loading/empty/error placeholder rows, existing lines 96, 114, 122, 151) to `colspan="6"`.

- [ ] **Step 2: Add the category filter dropdown**

In the toolbar area next to the existing "Hide Known Good" checkbox (existing lines 66-72):

```html
    <div class="ml-auto flex items-center gap-3">
      <select id="category-filter" class="bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600 mr-4">
        <option value="">Alle Kategorien</option>
      </select>
      <label class="flex items-center gap-2 text-sm cursor-pointer mr-4 text-slate-300">
        <input type="checkbox" id="hide-known-good" class="rounded bg-slate-800 border-slate-600 text-emerald-500 focus:ring-emerald-500">
        "Known Good" ausblenden
      </label>

    </div>
```

- [ ] **Step 3: Load categories and apply the filter in renderTargets()**

Add near the top of the `<script>` block (alongside `let allTargets = [];`):

```javascript
let urlCategories = [];

async function loadUrlCategories() {
  const res = await fetch('/api/url-categories');
  urlCategories = await res.json();
  const select = document.getElementById('category-filter');
  const options = ['<option value="">Alle Kategorien</option>'];
  for (const c of urlCategories) {
    const value = c.id === null ? 'none' : c.id;
    options.push(`<option value="${value}">${c.name}</option>`);
  }
  select.innerHTML = options.join('');
}
```

In `renderTargets()`, extend the filter (existing line 148):

```javascript
function renderTargets() {
  const tbody = document.getElementById('targets-body');
  const hideKnownGood = document.getElementById('hide-known-good').checked;
  const categoryFilter = document.getElementById('category-filter').value;

  tbody.innerHTML = '';

  const filtered = allTargets.filter(t => {
    if (hideKnownGood && t.is_known_good) return false;
    if (categoryFilter === '') return true;
    if (categoryFilter === 'none') return t.url_category_id === null || t.url_category_id === undefined;
    return String(t.url_category_id) === categoryFilter;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="text-center py-8 text-slate-500">Keine Ziele gefunden.</td></tr>';
    return;
  }
```

In the per-row `tr.innerHTML` template (existing lines 171-188), insert a new `<td>` for the category badge between the "Flows" `<td>` and the "Known Good" `<td>`:

```javascript
    const catBadge = (t.url_category_id !== null && t.url_category_id !== undefined)
      ? `<span class="text-xs px-2 py-0.5 rounded border" style="color:${t.url_category_color}; border-color:${t.url_category_color}; background-color:${t.url_category_color}22;">${t.url_category_name}</span>`
      : '<span class="text-slate-500">—</span>';

    tr.innerHTML = `
      <td class="px-6 py-3 whitespace-nowrap">
        <div class="font-medium text-white ${t.is_known_good ? 'text-emerald-400' : ''}"><a href="/client?ip=${t.ip}" class="hover:text-cyan-300 transition-colors hover:underline">${t.hostname}</a> ${isThreat}</div>
        <div class="text-xs text-slate-400 mt-0.5">${t.ip}</div>
      </td>
      <td class="px-6 py-3 whitespace-nowrap">
        <span class="mr-2 text-lg">${flag}</span><span class="text-slate-300">${t.country || 'Unbekannt'}</span>
      </td>
      <td class="px-6 py-3 text-right whitespace-nowrap font-mono text-cyan-400">
        ${humanBytes(t.bytes)}
      </td>
      <td class="px-6 py-3 text-right whitespace-nowrap text-slate-400">
        ${t.flow_count.toLocaleString()}
      </td>
      <td class="px-6 py-3 text-center whitespace-nowrap">
        ${catBadge}
      </td>
      <td class="px-6 py-3 text-center">
        ${toggleHtml}
      </td>
    `;
```

- [ ] **Step 4: Wire the filter listener and initial load**

Replace the existing init lines (197-199):

```javascript
document.getElementById('range').addEventListener('change', loadTargets);
document.getElementById('hide-known-good').addEventListener('change', renderTargets);

loadTargets();
```

with:

```javascript
document.getElementById('range').addEventListener('change', loadTargets);
document.getElementById('hide-known-good').addEventListener('change', renderTargets);
document.getElementById('category-filter').addEventListener('change', renderTargets);

loadUrlCategories();
loadTargets();
```

- [ ] **Step 5: Manual verification**

Open `/targets`. Confirm a "Kategorie" column appears with colored badges (or "—"), and the new dropdown filters the table client-side.

- [ ] **Step 6: Commit**

```bash
git add vm/webapp/templates/targets.html
git commit -m "feat: add category column and filter to /targets"
```

---

## Task 14: /sources page + nav link across all templates

**Files:**
- Create: `vm/webapp/templates/sources.html`
- Modify: 14 templates (nav link insertion before `/docs` anchor) + `analysis.html` (special-case insertion)

- [ ] **Step 1: Create sources.html**

```html
<!-- vm/webapp/templates/sources.html -->
<!DOCTYPE html>
<html lang="de" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watcher — Datenquellen</title>
<script src="/static/vendor/tailwind.js"></script>
<script src="/static/common.js"></script>
</head>
<body class="bg-slate-950 bg-gradient-to-br from-slate-950 via-[#0f172a] to-cyan-950/30 text-slate-200 h-screen flex flex-col font-sans">

    <header class="flex flex-wrap items-center gap-4 px-4 py-3 border-b border-white/10 bg-slate-900/60 backdrop-blur-md shadow-lg z-10 sticky top-0">
    <div class="flex items-center gap-3">
      <h1 class="text-lg font-semibold text-white tracking-wide">Network Watcher</h1>
      <span class="text-[10px] text-cyan-400 font-mono bg-cyan-950/50 px-1.5 py-0.5 rounded border border-cyan-800/50">v2.0</span>
    </div>

    <nav class="flex items-center gap-1.5 flex-wrap">
      <a href="/" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🌐 Weltansicht</a>
      <a href="/internal" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🏠 LAN-Graph</a>
      <a href="/topology" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🔌 Topologie</a>
      <a href="/client" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">💻 Client</a>
      <a href="/analysis" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🔍 Analysis</a>
      <a href="/trends" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">📈 Trends</a>
      <a href="/map" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🗺️ Map</a>
      <a href="/targets" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🎯 Ziele</a>
      <a href="/captures" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">💾 Captures</a>
      <a href="/alerts" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🚨 Alerts</a>
      <a href="/services" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🔍 Services</a>
      <a href="/clients" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">👥 Clients</a>
      <a href="/sources" class="bg-cyan-700/80 border-cyan-600 text-white font-medium text-xs px-2.5 py-1 rounded border transition-colors">📡 Quellen</a>
      <a href="/docs" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">📖 Doku</a>
    </nav>

    <div class="ml-auto flex items-center gap-3">
      <button id="refresh" class="bg-cyan-700/80 hover:bg-cyan-600 border border-cyan-600/50 text-white text-sm px-3 py-1 rounded backdrop-blur-sm transition-colors">Aktualisieren</button>
    </div>
  </header>

  <main class="flex-1 overflow-y-auto p-4 md:p-8 z-0 relative">
    <div class="w-[80%] max-w-none mx-auto bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-2xl overflow-hidden">
      <div class="p-6 border-b border-white/10 bg-slate-800/50">
        <h2 class="text-xl font-bold text-white">Datenquellen &amp; Sync-Status</h2>
        <p class="text-sm text-slate-400 mt-1">Status aller externen Feeds, von denen Network Watcher Daten bezieht (Bedrohungslisten, Domain-Reputationen, Kategorisierung, ...).</p>
      </div>

      <table class="w-full text-sm">
        <thead class="bg-slate-800/80 text-slate-300 text-xs uppercase tracking-wider">
          <tr>
            <th class="text-left px-6 py-3">Quelle</th>
            <th class="text-center px-6 py-3">Status</th>
            <th class="text-left px-6 py-3">Letzter Lauf</th>
            <th class="text-left px-6 py-3">Letzter Erfolg</th>
            <th class="text-right px-6 py-3">Datensätze</th>
            <th class="text-left px-6 py-3">Intervall</th>
            <th class="text-left px-6 py-3">Meldung</th>
          </tr>
        </thead>
        <tbody id="sources-body">
          <tr><td colspan="7" class="text-center py-8 text-slate-500">Lade...</td></tr>
        </tbody>
      </table>
    </div>
  </main>

<script>
const STATUS_BADGES = {
  ok: '🟢 OK',
  stale: '🟡 Veraltet',
  error: '🔴 Fehler',
  static: 'ℹ️ Statisch',
};

function formatTimestamp(ts) {
  if (ts === null || ts === undefined) return '—';
  return new Date(ts * 1000).toLocaleString('de-DE');
}

function formatInterval(seconds) {
  if (!seconds) return '—';
  if (seconds % 86400 === 0) return (seconds / 86400) + ' Tag(e)';
  if (seconds % 3600 === 0) return (seconds / 3600) + ' Std';
  if (seconds % 60 === 0) return (seconds / 60) + ' Min';
  return seconds + ' Sek';
}

async function loadSources() {
  const tbody = document.getElementById('sources-body');
  tbody.innerHTML = '<tr><td colspan="7" class="text-center py-8 text-slate-500">Lade...</td></tr>';
  try {
    const res = await fetch('/api/sources');
    const sources = await res.json();
    if (sources.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="text-center py-8 text-slate-500">Keine Quellen konfiguriert.</td></tr>';
      return;
    }
    tbody.innerHTML = sources.map(s => `
      <tr class="border-b border-slate-700/50 hover:bg-slate-700/30 transition-colors">
        <td class="px-6 py-3 font-medium text-white">${s.label}</td>
        <td class="px-6 py-3 text-center">${STATUS_BADGES[s.status] || s.status}</td>
        <td class="px-6 py-3 text-slate-400 whitespace-nowrap">${formatTimestamp(s.last_run)}</td>
        <td class="px-6 py-3 text-slate-400 whitespace-nowrap">${formatTimestamp(s.last_success)}</td>
        <td class="px-6 py-3 text-right text-cyan-400 font-mono">${s.record_count !== null && s.record_count !== undefined ? s.record_count.toLocaleString() : '—'}</td>
        <td class="px-6 py-3 text-slate-400 whitespace-nowrap">${formatInterval(s.interval_seconds)}</td>
        <td class="px-6 py-3 text-slate-400">${s.message || ''}</td>
      </tr>
    `).join('');
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="7" class="text-center py-8 text-red-400">Fehler: ${e}</td></tr>`;
  }
}

document.getElementById('refresh').addEventListener('click', loadSources);

loadSources();
</script>
</body>
</html>
```

- [ ] **Step 2: Insert the "📡 Quellen" nav link before `/docs` in the 14 standard templates**

Run this script — it inserts the inactive nav link immediately before the line containing `href="/docs"` in each of the 14 templates that already have it:

```bash
python3 - <<'EOF'
import pathlib

files = [
    "captures.html", "client.html", "services.html", "index.html", "clients.html",
    "docs.html", "topology.html", "rules.html", "map.html", "country.html",
    "targets.html", "trends.html", "internal.html", "alerts.html",
]
link = '      <a href="/sources" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">📡 Quellen</a>\n'
anchor = 'href="/docs"'

base = pathlib.Path("vm/webapp/templates")
for fname in files:
    p = base / fname
    lines = p.read_text().splitlines(keepends=True)
    out = []
    inserted = False
    for line in lines:
        if anchor in line and not inserted:
            out.append(link)
            inserted = True
        out.append(line)
    assert inserted, f"no /docs anchor found in {fname}"
    p.write_text("".join(out))
    print(f"updated {fname}")
EOF
```

- [ ] **Step 3: Insert the nav link into analysis.html (no `/docs` anchor)**

`analysis.html`'s nav ends with the `/clients` link (no `/docs` link). Insert the same "📡 Quellen" link immediately after the `/clients` line:

```bash
python3 - <<'EOF'
import pathlib

p = pathlib.Path("vm/webapp/templates/analysis.html")
link = '      <a href="/sources" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">📡 Quellen</a>\n'
lines = p.read_text().splitlines(keepends=True)
out = []
inserted = False
for line in lines:
    out.append(line)
    if 'href="/clients"' in line and not inserted:
        out.append(link)
        inserted = True
assert inserted
p.write_text("".join(out))
print("updated analysis.html")
EOF
```

- [ ] **Step 4: Register the /sources route**

Confirmed already added in Task 7 (`GET /sources` → `sources.html`). No further change needed here.

- [ ] **Step 5: Verify nav link coverage**

Run: `cd vm/webapp && grep -rl 'href="/sources"' templates/*.html | wc -l`
Expected: `16` (14 updated templates + `analysis.html` + `sources.html` itself)

- [ ] **Step 6: Run the main API test (now including the /sources page check)**

Run: `cd vm/webapp && python3 test_main_url_category_api.py`
Expected: `OK`

- [ ] **Step 7: Manual verification**

Open `/sources` in the browser. Confirm the table renders with status badges for `tranco`, `threat_intel`, `ut1_categories`, `categorize_ips`, `snmp_mapper`, `cyberpulse`, and a `geoip` row. Confirm the "📡 Quellen" nav link appears (and is highlighted) on every page.

- [ ] **Step 8: Commit**

```bash
git add vm/webapp/templates/sources.html vm/webapp/templates/*.html
git commit -m "feat: add /sources feed-status page and nav link across all pages"
```

---

## Task 15: index.html — category filter, tooltip, dimming

**Files:**
- Modify: `vm/webapp/templates/index.html`

- [ ] **Step 1: Add the category filter dropdown to the toolbar**

In the toolbar (existing lines 57-89), next to the existing "Hide Known" checkbox (existing lines 70-73):

```html
      <select id="category-filter" class="bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600">
        <option value="">Alle Kategorien</option>
      </select>
```

- [ ] **Step 2: Add category-dimmed style rules**

In the Cytoscape `style: [...]` array (existing lines 232-278), add two new rules at the end of the array (after the last existing rule, before the closing `]`):

```javascript
        { selector: 'node.category-dimmed', style: { 'opacity': 0.15 } },
        { selector: 'edge.category-dimmed', style: { 'opacity': 0.08 } },
```

These use a dedicated `category-dimmed` class (not the existing `dimmed` class) so category filtering doesn't interfere with the tap-to-focus/search dimming logic, which already manages `dimmed` on the same elements.

- [ ] **Step 3: Add the category line to the hover tooltip**

In the tooltip handler (existing lines 281-312), where `content.innerHTML` is built alongside the `threat` variable, add:

```javascript
        const categoryLine = (d.url_category_id !== null && d.url_category_id !== undefined)
          ? `<div style="color: ${d.url_category_color}">🏷 ${d.url_category_name}</div>`
          : '';
```

and include `${categoryLine}` in the `content.innerHTML` template string, alongside the existing `${threat}` line.

- [ ] **Step 4: Add loadUrlCategories() and applyCategoryFilter()**

Add these functions near `renderGraph()`:

```javascript
let urlCategories = [];

async function loadUrlCategories() {
  const res = await fetch('/api/url-categories');
  urlCategories = await res.json();
  const select = document.getElementById('category-filter');
  const options = ['<option value="">Alle Kategorien</option>'];
  for (const c of urlCategories) {
    const value = c.id === null ? 'none' : c.id;
    options.push(`<option value="${value}">${c.name}</option>`);
  }
  select.innerHTML = options.join('');
}

function applyCategoryFilter() {
  const filter = document.getElementById('category-filter').value;
  cy.nodes().forEach(n => {
    if (!filter) {
      n.removeClass('category-dimmed');
      return;
    }
    const catId = n.data('url_category_id');
    const matches = filter === 'none'
      ? (catId === null || catId === undefined)
      : String(catId) === filter;
    n.toggleClass('category-dimmed', !matches);
  });
  cy.edges().forEach(e => {
    if (!filter) { e.removeClass('category-dimmed'); return; }
    const dim = e.source().hasClass('category-dimmed') || e.target().hasClass('category-dimmed');
    e.toggleClass('category-dimmed', dim);
  });
}
```

- [ ] **Step 5: Call applyCategoryFilter() after render and wire the filter listener**

At the end of `renderGraph()`, immediately after the existing `cy.layout({...}).run();` (existing line 427), add:

```javascript
  applyCategoryFilter();
```

Add the change listener alongside the other toolbar listeners:

```javascript
document.getElementById('category-filter').addEventListener('change', applyCategoryFilter);
```

Call `loadUrlCategories();` once during page initialization (alongside whatever existing init call kicks off `renderGraph()`).

- [ ] **Step 6: Manual verification**

Open `/`. Confirm the new "Alle Kategorien" dropdown is populated, selecting a category dims non-matching nodes/edges using the new `category-dimmed` style (not the existing tap-focus `dimmed` style), and the tooltip shows a `🏷 <category>` line in the category's color.

- [ ] **Step 7: Commit**

```bash
git add vm/webapp/templates/index.html
git commit -m "feat: add category filter, tooltip, and dimming to world-view graph"
```

---

## Task 16: topology.html — category filter, tooltip, dimming

**Files:**
- Modify: `vm/webapp/templates/topology.html`

- [ ] **Step 1: Add the category filter dropdown to the toolbar**

In the toolbar (existing lines 59-84):

```html
      <select id="category-filter" class="bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600">
        <option value="">Alle Kategorien</option>
      </select>
```

- [ ] **Step 2: Add category-dimmed style rules**

After the existing `node.dimmed` / `edge.dimmed` rules (existing lines 330-331), add:

```javascript
        { selector: 'node.category-dimmed', style: { 'opacity': 0.12, 'shadow-opacity': 0 } },
        { selector: 'edge.category-dimmed', style: { 'opacity': 0.07, 'line-color': '#475569', 'target-arrow-color': '#475569' } },
```

A dedicated `category-dimmed` class is used (not `dimmed`) because `dimmed` is heavily used by the existing tap-to-focus/drilldown logic (existing lines 369, 401, 414-420, 452-453, 473, 509-514) — reusing it would cause resetting tap-focus to also clear category filtering and vice versa.

- [ ] **Step 3: Add the category line to the hover tooltip**

In `cy.on('mouseover', 'node, edge', ...)` (existing lines 367-391), where `html` is built from `d = ele.data()`, add:

```javascript
    if (d.url_category_id !== null && d.url_category_id !== undefined) {
      html += `<div style="color: ${d.url_category_color}">🏷 ${d.url_category_name}</div>`;
    }
```

This works without any backend changes to the mouseover handler's data source: `topology_data()` (Task 6) already includes `url_category_id`/`url_category_name`/`url_category_color` in every node's `data`, and the existing node-add loop (existing lines 640-668) spreads `...n.data` into both new and updated Cytoscape elements, so the fields are automatically present on `d`.

- [ ] **Step 4: Add loadUrlCategories() and applyCategoryFilter()**

Add these functions (same logic as `index.html`, operating on this page's `cy` instance):

```javascript
let urlCategories = [];

async function loadUrlCategories() {
  const res = await fetch('/api/url-categories');
  urlCategories = await res.json();
  const select = document.getElementById('category-filter');
  const options = ['<option value="">Alle Kategorien</option>'];
  for (const c of urlCategories) {
    const value = c.id === null ? 'none' : c.id;
    options.push(`<option value="${value}">${c.name}</option>`);
  }
  select.innerHTML = options.join('');
}

function applyCategoryFilter() {
  const filter = document.getElementById('category-filter').value;
  cy.nodes().forEach(n => {
    if (!filter) {
      n.removeClass('category-dimmed');
      return;
    }
    const catId = n.data('url_category_id');
    const matches = filter === 'none'
      ? (catId === null || catId === undefined)
      : String(catId) === filter;
    n.toggleClass('category-dimmed', !matches);
  });
  cy.edges().forEach(e => {
    if (!filter) { e.removeClass('category-dimmed'); return; }
    const dim = e.source().hasClass('category-dimmed') || e.target().hasClass('category-dimmed');
    e.toggleClass('category-dimmed', dim);
  });
}
```

- [ ] **Step 5: Call applyCategoryFilter() after the node-add loop and wire the filter listener**

Immediately after the existing `if (toAdd.length > 0) cy.add(toAdd);` (existing line 711), add:

```javascript
  applyCategoryFilter();
```

Add the change listener alongside the other toolbar listeners:

```javascript
document.getElementById('category-filter').addEventListener('change', applyCategoryFilter);
```

Call `loadUrlCategories();` once during page initialization.

- [ ] **Step 6: Manual verification**

Open `/topology`. Confirm the dropdown filters devices by category (using the new dimmed style, independent of click-to-focus dimming), and hovering a node/edge shows the `🏷 <category>` tooltip line.

- [ ] **Step 7: Commit**

```bash
git add vm/webapp/templates/topology.html
git commit -m "feat: add category filter, tooltip, and dimming to topology graph"
```

---

## Self-Review

**1. Spec coverage**

- §1 Data model → Task 1 (`url_categories`, `domain_category_map`, `feed_status`, 3 new `ip_metadata` columns via idempotent `ALTER TABLE`).
- §2 Feed importers → Task 3 (`feed_status.py`), Task 9 (`update_category_feed.py` / UT1), Task 8 (`categorize_ips.py`), Task 10 (wiring into `analytics.py` + the 4 existing scripts), Task 11 (systemd timer + Cloudflare token env).
- §3 API endpoints → Task 7 (`/api/url-categories`, `/api/devices/{ip}/url-category`, `/api/devices/{ip}`, `/api/sources`, `/sources` route) + Task 6 (graph/topology/targets payloads gain `url_category_*`).
- §4 UI changes → Task 12 (`client.html` info card), Task 13 (`targets.html` column + filter), Task 14 (`sources.html` + nav), Task 15/16 (`index.html`/`topology.html` filter + tooltip + dimming, no change to existing color/border logic).
- §5 Systemd → Task 11.
- §6 Out of scope → no tasks added for category CRUD UI, on-demand `/client` re-categorization, or IPv6 special-casing — consistent with spec.

**2. Placeholder scan**

No `TBD`/`TODO`/"implement later" remain. All code blocks are complete. The one spot needing implementer judgment is Task 6's exact variable names for the IP/metadata lookup inside `graph_data()`/`topology_data()`/`external_targets()` (since those loops' existing variable names weren't pinned down character-for-character in this plan) — the plan gives the precise dict key (`_url_category_fields(metadata.get(<ip-var>, {}), url_cats)`) and tells the implementer which existing variable to substitute, which is a normal "read the surrounding code" step, not a missing implementation.

**3. Type/naming consistency**

- `_url_categories(conn)` (Task 4) is consumed identically in Task 6 (graph/topology/targets) — same dict shape `{id: {"id", "name", "color"}}`.
- `_url_category_fields(meta, url_cats)` (Task 4) returns `{"url_category_id", "url_category_name", "url_category_color"}` everywhere — used identically in Task 6's four call sites.
- `UNCATEGORIZED = {"id": None, "name": "Uncategorized", "color": "#475569"}` (Task 4) is the single source for both `list_url_categories()`'s first entry and `_url_category_fields()`'s fallback — Task 7's test and Task 12/13/15/16's frontend `option value=""`/`"none"` handling all agree on `id: null` ↔ `category_id: null` ↔ JS `null`/`""`.
- `set_url_category(ip, category_id)` (Task 4) matches the body shape of `UrlCategoryUpdate` (Task 7) and the JS payload in Tasks 12/13/15/16 (`{category_id: value}`).
- `ip_detail(ip)` (Task 4) return shape matches exactly what Task 7's `GET /api/devices/{ip}` returns and what Task 12's `loadInfoCard()` consumes (`ip, domain, country, org, is_known_good, url_category_id, url_category_name, url_category_color, url_category_source`).
- `sources_status()` (Task 5) return shape matches Task 7's `GET /api/sources` and Task 14's `loadSources()`/`STATUS_BADGES` keys (`ok`, `stale`, `error`, `static`).
- `category-dimmed` class name and its two style rules are introduced once per page (Task 15 for `index.html`, Task 16 for `topology.html`) and referenced consistently by `applyCategoryFilter()` in both tasks — deliberately distinct from the existing `dimmed` class for the reasons documented in each task.
- `feed_status.record_feed_status(conn, name, label, record_count, status, message, interval_seconds, now=None)` (Task 3) signature is used identically by Tasks 8, 9, and 10 (5 call sites total).

No gaps found; plan is ready for execution.


