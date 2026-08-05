# AI-Assisted Device Categorization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a bulk "suggest device type" action to `/clients` that fills empty `device_type` cells from MAC-vendor + hostname rules, falling back to the existing Ollama/llmproxy LLM path only when inconclusive, visually marked as AI-origin until a human edits the cell.

**Architecture:** A bundled local IEEE OUI table (`webapp/data/oui.json`) backs a small rule-based classifier (`webapp/categorize.py`); when no rule matches, it calls the same Ollama `/api/chat` JSON-mode pattern `main.py` already uses for `/api/analyze`. A new `device_type_source` column on `ip_metadata` tracks provenance ('ai' vs 'manual'). A new bulk endpoint writes suggestions for empty-`device_type` devices (capped at 50/call); the existing manual-edit endpoint now stamps `'manual'` on every write. `clients.html` gets a trigger button and a CSS marker for AI-sourced cells.

**Tech Stack:** Python 3 (FastAPI, sqlite3, httpx), vanilla JS/Jinja2 templates — matches the existing netwatch webapp stack exactly, no new dependencies.

## Global Constraints

- No pytest in this repo — tests are plain scripts using `assert`, run via `python3 <file>.py` (see `vm/webapp/test_url_categories.py`). Follow that exact style.
- No runtime external network calls for OUI lookup — table is bundled at build/commit time (`webapp/data/oui.json`), not fetched per-request.
- `category` (color group) stays 100% manual — do not touch `device_categories`/`device_category_assignments` or `/api/devices/{ip}/category`.
- `os_name` suggestion is out of scope — do not add rules or LLM calls for it.
- Bulk endpoint must process at most 50 devices per call (bounded request time, no background job).
- Deploy is LabControl-only (`netwatch.yml` playbook, `lifecycle_action=update`) — never hand-deploy. See repo `CLAUDE.md`.

---

## Task 1: Bundled OUI vendor table + lookup module

**Files:**
- Create: `vm/scripts/update_oui.py`
- Create: `vm/webapp/data/oui.json` (generated output, committed)
- Create: `vm/webapp/oui.py`
- Test: `vm/webapp/test_oui.py`

**Interfaces:**
- Produces: `oui.lookup_vendor(mac: str) -> str | None` — used by Task 3.

- [ ] **Step 1: Write the OUI table generator script**

```python
# vm/scripts/update_oui.py
"""One-off/occasional script to regenerate webapp/data/oui.json from the
IEEE MA-L registry. Not run at deploy time or runtime -- re-run by hand
every so often and commit the updated JSON.

Usage: python3 update_oui.py
"""
import json
import re
import urllib.request
from pathlib import Path

OUI_URL = "https://standards-oui.ieee.org/oui/oui.txt"
OUTPUT_PATH = Path(__file__).parent.parent / "webapp" / "data" / "oui.json"

LINE_RE = re.compile(r"^([0-9A-F]{6})\s+\(hex\)\s+(.+)$")


def fetch_and_parse() -> dict[str, str]:
    with urllib.request.urlopen(OUI_URL, timeout=30) as resp:
        text = resp.read().decode("utf-8", errors="replace")

    table: dict[str, str] = {}
    for line in text.splitlines():
        m = LINE_RE.match(line.strip())
        if not m:
            continue
        prefix, vendor = m.group(1), m.group(2).strip()
        table[prefix] = vendor
    return table


def main():
    table = fetch_and_parse()
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(table, ensure_ascii=False, indent=0, sort_keys=True))
    print(f"Wrote {len(table)} OUI entries to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
```

- [ ] **Step 2: Run the generator to produce the initial data file**

Run: `cd vm/scripts && python3 update_oui.py`
Expected: `Wrote N entries to .../vm/webapp/data/oui.json` with N in the tens of thousands, and the file exists.

If network access is unavailable in the execution environment, create
`vm/webapp/data/oui.json` by hand with at minimum these entries (real
IEEE-assigned prefixes, sufficient for Task 1's test and Task 3's rule
fixtures) and re-run the script later to get the full table:

```json
{"F80DAC": "Hewlett Packard", "001A11": "Google, Inc.", "3C5AB4": "Google, Inc.", "B827EB": "Raspberry Pi Foundation", "DCA632": "Ubiquiti Networks Inc.", "001132": "Silex Technology, Inc.", "0016CB": "Apple, Inc.", "3C0754": "Apple, Inc."}
```

- [ ] **Step 3: Write the lookup module**

```python
# vm/webapp/oui.py
"""Bundled MAC-vendor (OUI) lookup. No network calls -- the table is a
static JSON file regenerated occasionally by scripts/update_oui.py and
committed to git."""
import json
import logging
from pathlib import Path

log = logging.getLogger("netwatch.oui")

_DATA_PATH = Path(__file__).parent / "data" / "oui.json"

try:
    _TABLE: dict[str, str] = json.loads(_DATA_PATH.read_text())
except Exception as exc:
    log.warning("failed to load OUI table from %s: %s", _DATA_PATH, exc)
    _TABLE = {}


def lookup_vendor(mac: str | None) -> str | None:
    """mac like 'aa:bb:cc:dd:ee:ff' or 'AA-BB-CC-DD-EE-FF' -> vendor name or None."""
    if not mac:
        return None
    normalized = mac.upper().replace(":", "").replace("-", "")
    if len(normalized) < 6:
        return None
    return _TABLE.get(normalized[:6])
```

- [ ] **Step 4: Write the test**

```python
# vm/webapp/test_oui.py
import oui

assert oui.lookup_vendor("f8:0d:ac:1c:e8:5e") == "Hewlett Packard", oui.lookup_vendor("f8:0d:ac:1c:e8:5e")
assert oui.lookup_vendor("F8-0D-AC-1C-E8-5E") == "Hewlett Packard"
assert oui.lookup_vendor("ff:ff:ff:ff:ff:ff") is None
assert oui.lookup_vendor(None) is None
assert oui.lookup_vendor("") is None

print("test_oui.py: OK")
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `cd vm/webapp && python3 test_oui.py`
Expected: `test_oui.py: OK`. If it fails on the vendor string not matching,
check the exact spelling for prefix `F80DAC` in the generated
`data/oui.json` (IEEE registry text sometimes has trailing legal-entity
suffixes like ", Inc." — copy whatever the file actually contains into
the test's expected value) rather than changing `oui.py`'s logic.

- [ ] **Step 6: Commit**

```bash
cd /home/user/Documents/gitlab/netwatch
git add vm/scripts/update_oui.py vm/webapp/data/oui.json vm/webapp/oui.py vm/webapp/test_oui.py
git commit -m "Add bundled OUI vendor lookup (webapp/oui.py)"
```

---

## Task 2: `device_type_source` schema migration

**Files:**
- Create: `vm/importer/device_type_schema.py`
- Modify: `vm/webapp/db.py:83` (add call alongside the existing `ensure_categorization_schema(conn)`)
- Test: `vm/webapp/test_device_type_schema.py`

**Interfaces:**
- Consumes: none.
- Produces: `device_type_schema.ensure_device_type_schema(conn)` — called
  from `db.get_conn()`. After it runs, `ip_metadata` has a
  `device_type_source` column (`NULL | 'manual' | 'ai'`).

- [ ] **Step 1: Write the migration module**

```python
# vm/importer/device_type_schema.py
"""Adds device_type_source to ip_metadata. Mirrors the no-migration-
framework pattern in categorization_schema.py: ALTER TABLE wrapped in
try/except OperationalError, idempotent, caller commits."""
import sqlite3

DEVICE_TYPE_COLUMNS = [
    ("device_type_source", "TEXT"),  # NULL | 'manual' | 'ai'
]


def ensure_device_type_schema(conn):
    for col_name, col_def in DEVICE_TYPE_COLUMNS:
        try:
            conn.execute(f"ALTER TABLE ip_metadata ADD COLUMN {col_name} {col_def}")
        except sqlite3.OperationalError:
            pass
```

- [ ] **Step 2: Wire it into `db.get_conn()`**

In `vm/webapp/db.py`, the import line at the top currently reads:

```python
from categorization_schema import ensure_categorization_schema, URL_CATEGORIES
```

Change it to also import the new helper:

```python
from categorization_schema import ensure_categorization_schema, URL_CATEGORIES
from device_type_schema import ensure_device_type_schema
```

Then in `get_conn()` (currently around line 83), change:

```python
    ensure_categorization_schema(conn)
    conn.commit()
    return conn
```

to:

```python
    ensure_categorization_schema(conn)
    ensure_device_type_schema(conn)
    conn.commit()
    return conn
```

- [ ] **Step 3: Write the test**

```python
# vm/webapp/test_device_type_schema.py
import os
import sqlite3
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent.parent / "importer" / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

conn = db.get_conn()
cols = [row[1] for row in conn.execute("PRAGMA table_info(ip_metadata)")]
assert "device_type_source" in cols, cols

# Idempotent: calling get_conn() again must not raise.
conn.close()
conn2 = db.get_conn()
cols2 = [row[1] for row in conn2.execute("PRAGMA table_info(ip_metadata)")]
assert cols2.count("device_type_source") == 1, cols2
conn2.close()

print("test_device_type_schema.py: OK")
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd vm/webapp && python3 test_device_type_schema.py`
Expected: `test_device_type_schema.py: OK`

- [ ] **Step 5: Commit**

```bash
cd /home/user/Documents/gitlab/netwatch
git add vm/importer/device_type_schema.py vm/webapp/db.py vm/webapp/test_device_type_schema.py
git commit -m "Add device_type_source column migration"
```

---

## Task 3: Rule-based + LLM-fallback classifier

**Files:**
- Create: `vm/webapp/categorize.py`
- Test: `vm/webapp/test_categorize.py`

**Interfaces:**
- Consumes: `oui.lookup_vendor(mac)` (Task 1).
- Produces: `categorize.suggest_device_type_rule_based(mac: str | None, hostname: str | None) -> str | None`
  and `async categorize.suggest_device_type(mac, hostname, ollama_config: dict) -> tuple[str | None, str | None]`
  (the tuple is `(device_type, source)` where `source` is `"oui"` or
  `"llm"`, or `(None, None)` if nothing conclusive). `ollama_config` is
  the exact dict shape returned by `main.get_ollama_config()`:
  `{"ollama_url": str, "ollama_token": str, "ollama_model": str, "curated_models": list}`.
  Used by Task 5.

- [ ] **Step 1: Write the rule table and rule-based function**

```python
# vm/webapp/categorize.py
"""Device-type suggestion pipeline for /clients: cheap rule-based pass
first (MAC vendor + hostname), LLM fallback only when inconclusive.
Mirrors the Ollama call pattern main.py uses for /api/analyze."""
import logging
import re

import httpx

from oui import lookup_vendor

log = logging.getLogger("netwatch.categorize")

# (vendor_substring_lower, hostname_regex_or_None) -> device_type.
# First match wins. Extend as real-world hostnames/vendors show gaps --
# not meant to be exhaustive, the LLM fallback covers the rest.
RULES: list[tuple[str, "re.Pattern | None", str]] = [
    ("ubiquiti", None, "Netzwerk-Gerät"),
    ("raspberry pi", None, "Raspberry Pi"),
    ("apple", re.compile(r"iphone", re.I), "Smartphone"),
    ("apple", re.compile(r"ipad", re.I), "Tablet"),
    ("apple", re.compile(r"macbook|imac", re.I), "Computer"),
    (None, re.compile(r"printer|epson|brother", re.I), "Drucker"),
    (None, re.compile(r"\bnas\b|synology|qnap", re.I), "NAS"),
    (None, re.compile(r"switch", re.I), "Netzwerk-Switch"),
    (None, re.compile(r"\bap\b|access.?point", re.I), "Access Point"),
    (None, re.compile(r"cam(era)?\b", re.I), "Kamera"),
    (None, re.compile(r"tv\b|firetv|chromecast|roku", re.I), "Smart-TV / Streaming"),
]

SUGGESTED_VOCABULARY = sorted({r[2] for r in RULES})


def suggest_device_type_rule_based(mac: str | None, hostname: str | None) -> str | None:
    vendor = (lookup_vendor(mac) or "").lower()
    host = hostname or ""
    for vendor_sub, host_re, device_type in RULES:
        if vendor_sub is not None and vendor_sub not in vendor:
            continue
        if host_re is not None and not host_re.search(host):
            continue
        return device_type
    return None
```

- [ ] **Step 2: Write the rule-based test cases**

```python
# vm/webapp/test_categorize.py
import categorize

# Vendor-only rule
assert categorize.suggest_device_type_rule_based("DC:A6:32:11:22:33", "somehost") == "Netzwerk-Gerät"

# Vendor + hostname rule
assert categorize.suggest_device_type_rule_based("00:16:CB:11:22:33", "Marcos-iPhone") == "Smartphone"

# Hostname-only rule (vendor unknown/irrelevant)
assert categorize.suggest_device_type_rule_based(None, "office-printer-2") == "Drucker"
assert categorize.suggest_device_type_rule_based("AA:BB:CC:11:22:33", "living-room-tv") == "Smart-TV / Streaming"

# No match at all
assert categorize.suggest_device_type_rule_based("AA:BB:CC:11:22:33", "random-host-1") is None
assert categorize.suggest_device_type_rule_based(None, None) is None

print("test_categorize.py (rule-based): OK")
```

- [ ] **Step 3: Run to verify the rule-based tests pass**

Run: `cd vm/webapp && python3 test_categorize.py`
Expected: `test_categorize.py (rule-based): OK`

- [ ] **Step 4: Add the LLM fallback function**

Append to `vm/webapp/categorize.py`:

```python
LLM_SYSTEM_PROMPT = """\
Du hilfst dabei, Geräte in einem privaten Heimnetzwerk anhand von \
MAC-Hersteller und Hostname zu klassifizieren.

Antworte AUSSCHLIESSLICH mit einem JSON-Objekt exakt dieser Form:
{"device_type": "Kurzer Gerätetyp auf Deutsch, 1-3 Wörter"}

Beispiele für übliche Typen (keine feste Liste, nutze was am besten passt): \
Netzwerk-Gerät, Raspberry Pi, Smartphone, Tablet, Computer, Drucker, NAS, \
Netzwerk-Switch, Access Point, Kamera, Smart-TV / Streaming.

Wenn du keine sinnvolle Vermutung treffen kannst, antworte mit \
{"device_type": null}. Erfinde nichts, das nicht aus Hersteller/Hostname \
ableitbar ist.
"""


async def _suggest_device_type_llm(
    vendor: str | None, hostname: str | None, ollama_config: dict
) -> str | None:
    user_prompt = f"Hersteller: {vendor or 'unbekannt'}\nHostname: {hostname or 'unbekannt'}"
    headers = (
        {"Authorization": f"Bearer {ollama_config['ollama_token']}"}
        if ollama_config.get("ollama_token")
        else {}
    )
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{ollama_config['ollama_url']}/api/chat",
                headers=headers,
                json={
                    "model": ollama_config["ollama_model"],
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": LLM_SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    "stream": False,
                },
            )
            resp.raise_for_status()
            data = resp.json()
        import json as _json
        result = _json.loads(data["message"]["content"])
        device_type = result.get("device_type")
        return device_type if device_type else None
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        log.warning("LLM device-type suggestion failed: %s", exc)
        return None


async def suggest_device_type(
    mac: str | None, hostname: str | None, ollama_config: dict
) -> tuple[str | None, str | None]:
    rule_result = suggest_device_type_rule_based(mac, hostname)
    if rule_result:
        return rule_result, "oui"

    vendor = lookup_vendor(mac)
    llm_result = await _suggest_device_type_llm(vendor, hostname, ollama_config)
    if llm_result:
        return llm_result, "llm"

    return None, None
```

- [ ] **Step 5: Write the LLM-fallback tests (mocked, no real network)**

Append to `vm/webapp/test_categorize.py`:

```python
import asyncio
import httpx
import respx

_FAKE_CFG = {"ollama_url": "http://fake-ollama:11435", "ollama_token": "", "ollama_model": "test-model"}


@respx.mock
def test_llm_fallback_success():
    respx.post("http://fake-ollama:11435/api/chat").mock(
        return_value=httpx.Response(200, json={"message": {"content": '{"device_type": "Spielekonsole"}'}})
    )
    result = asyncio.run(categorize.suggest_device_type("AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG))
    assert result == ("Spielekonsole", "llm"), result


@respx.mock
def test_llm_fallback_unreachable():
    respx.post("http://fake-ollama:11435/api/chat").mock(side_effect=httpx.ConnectError("refused"))
    result = asyncio.run(categorize.suggest_device_type("AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG))
    assert result == (None, None), result


@respx.mock
def test_llm_fallback_null_response():
    respx.post("http://fake-ollama:11435/api/chat").mock(
        return_value=httpx.Response(200, json={"message": {"content": '{"device_type": null}'}})
    )
    result = asyncio.run(categorize.suggest_device_type("AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG))
    assert result == (None, None), result


def test_rule_match_skips_llm_entirely():
    # No respx mock active -- if this reaches out over the network it errors,
    # proving the rule-based match short-circuits before any HTTP call.
    result = asyncio.run(categorize.suggest_device_type("DC:A6:32:11:22:33", "somehost", _FAKE_CFG))
    assert result == ("Netzwerk-Gerät", "oui"), result


test_llm_fallback_success()
test_llm_fallback_unreachable()
test_llm_fallback_null_response()
test_rule_match_skips_llm_entirely()

print("test_categorize.py (LLM fallback): OK")
```

Check whether `respx` is already available: run
`python3 -c "import respx"` in `vm/webapp`. If it raises `ModuleNotFoundError`,
add it as a test-only dependency: check `vm/webapp/requirements.txt` for
a `requirements-dev.txt` sibling or a `# test-only` comment convention;
if none exists, create `vm/webapp/requirements-dev.txt` containing
`respx>=0.20` and note in this task's commit message that it must be
installed manually before running `test_categorize.py` locally
(container test execution is out of scope for this plan — matches the
repo's existing script-style, manually-run test convention).

- [ ] **Step 6: Run the full test file to verify everything passes**

Run: `cd vm/webapp && python3 test_categorize.py`
Expected: both `OK` lines printed, no assertion errors, no unmocked
network calls (respx raises if a request isn't matched by a registered
mock, which would fail the run — that's the intended check for
Step 5's "skips LLM entirely" test).

- [ ] **Step 7: Commit**

```bash
cd /home/user/Documents/gitlab/netwatch
git add vm/webapp/categorize.py vm/webapp/test_categorize.py vm/webapp/requirements-dev.txt 2>/dev/null
git add -u
git commit -m "Add rule-based + LLM-fallback device-type classifier"
```

---

## Task 4: `db.py` — expose `device_type_source`, add suggestion writer, stamp manual edits

**Files:**
- Modify: `vm/webapp/db.py` (three separate edits, detailed below)

**Interfaces:**
- Consumes: nothing new.
- Produces:
  - `db.device_list(new_days=2)` — each returned dict gains a
    `"device_type_source"` key (`None | "manual" | "ai"`).
  - `db.set_device_type_suggestion(ip: str, device_type: str, source: str) -> None` — new function.
  - `db.set_device_metadata(ip, os_name, device_type)` — unchanged
    signature, now also sets `device_type_source='manual'` whenever
    `device_type` is written.

- [ ] **Step 1: Include `device_type_source` in `_ip_metadata()`**

In `vm/webapp/db.py`, function `_ip_metadata` (around line 127-135)
currently selects:

```python
        direct = {
            row["ip"]: dict(row)
            for row in conn.execute(
                "SELECT ip, country, asn, org, domain, threat_level, is_known_good, switch_port, os_name, device_type, "
                "url_category_id, url_category_source FROM ip_metadata"
            )
        }
```

Add `device_type_source` to the selected columns:

```python
        direct = {
            row["ip"]: dict(row)
            for row in conn.execute(
                "SELECT ip, country, asn, org, domain, threat_level, is_known_good, switch_port, os_name, device_type, "
                "device_type_source, url_category_id, url_category_source FROM ip_metadata"
            )
        }
```

- [ ] **Step 2: Include it in `device_list()`'s output dict**

In `device_list()` (around line 945-959), the per-device dict currently
ends with:

```python
            "switch_port": meta.get("switch_port"),
            "os_name": meta.get("os_name"),
            "device_type": meta.get("device_type")
        })
```

Add the new field:

```python
            "switch_port": meta.get("switch_port"),
            "os_name": meta.get("os_name"),
            "device_type": meta.get("device_type"),
            "device_type_source": meta.get("device_type_source")
        })
```

- [ ] **Step 3: Add `set_device_type_suggestion()` and update `set_device_metadata()`**

`set_device_metadata` (around line 1005-1017) currently:

```python
def set_device_metadata(ip: str, os_name: str | None, device_type: str | None):
    conn = get_conn()
    now = int(time.time())
    conn.execute(
        """INSERT INTO ip_metadata (ip, os_name, device_type, updated_at) VALUES (?, ?, ?, ?)
           ON CONFLICT(ip) DO UPDATE SET 
           os_name = excluded.os_name, 
           device_type = excluded.device_type, 
           updated_at = excluded.updated_at""",
        (ip, os_name, device_type, now),
    )
    conn.commit()
    conn.close()
```

Replace with (adds `device_type_source='manual'` to both the insert and
the update):

```python
def set_device_metadata(ip: str, os_name: str | None, device_type: str | None):
    conn = get_conn()
    now = int(time.time())
    conn.execute(
        """INSERT INTO ip_metadata (ip, os_name, device_type, device_type_source, updated_at)
           VALUES (?, ?, ?, 'manual', ?)
           ON CONFLICT(ip) DO UPDATE SET 
           os_name = excluded.os_name, 
           device_type = excluded.device_type, 
           device_type_source = 'manual',
           updated_at = excluded.updated_at""",
        (ip, os_name, device_type, now),
    )
    conn.commit()
    conn.close()


def set_device_type_suggestion(ip: str, device_type: str, source: str):
    """Writes an AI-suggested device_type without touching os_name.
    source is 'oui' or 'llm' (both stored as device_type_source='ai' --
    the UI only distinguishes ai vs manual, not which pipeline stage
    produced it)."""
    conn = get_conn()
    now = int(time.time())
    conn.execute(
        """INSERT INTO ip_metadata (ip, device_type, device_type_source, updated_at)
           VALUES (?, ?, 'ai', ?)
           ON CONFLICT(ip) DO UPDATE SET
           device_type = excluded.device_type,
           device_type_source = 'ai',
           updated_at = excluded.updated_at""",
        (ip, device_type, now),
    )
    conn.commit()
    conn.close()
```

- [ ] **Step 4: Write a script-style test for the new/changed behavior**

```python
# vm/webapp/test_device_type_suggestion.py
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
conn.execute(
    "INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, proto, bytes, packets, first_seen, last_seen) "
    "VALUES ('192.168.10.50', '192.168.10.1', 12345, 80, 'tcp', 100, 1, ?, ?)",
    (int(time.time()), int(time.time())),
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path
os.environ["NETWATCH_GATEWAY_IP"] = "192.168.10.254"  # keep .1 out of the "is gateway" skip

import db

# set_device_type_suggestion writes device_type + source='ai'
db.set_device_type_suggestion("192.168.10.50", "Netzwerk-Gerät", "oui")
devices = db.device_list()
dev = next(d for d in devices if d["ip"] == "192.168.10.50")
assert dev["device_type"] == "Netzwerk-Gerät", dev
assert dev["device_type_source"] == "ai", dev

# set_device_metadata (the manual-edit path) flips it back to 'manual'
db.set_device_metadata("192.168.10.50", None, "Laptop")
devices = db.device_list()
dev = next(d for d in devices if d["ip"] == "192.168.10.50")
assert dev["device_type"] == "Laptop", dev
assert dev["device_type_source"] == "manual", dev

print("test_device_type_suggestion.py: OK")
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `cd vm/webapp && python3 test_device_type_suggestion.py`
Expected: `test_device_type_suggestion.py: OK`. If `dev` isn't found,
double check `NETWATCH_GATEWAY_IP` is set before `import db` (module-level
`GATEWAY_IP` is read once at import time) and doesn't collide with
`192.168.10.50`.

- [ ] **Step 6: Commit**

```bash
cd /home/user/Documents/gitlab/netwatch
git add vm/webapp/db.py vm/webapp/test_device_type_suggestion.py
git commit -m "Track device_type_source in db.py, add suggestion writer"
```

---

## Task 5: Bulk-suggest API endpoint

**Files:**
- Modify: `vm/webapp/main.py`

**Interfaces:**
- Consumes: `db.device_list()`, `db.set_device_type_suggestion(ip, device_type, source)` (Task 4);
  `categorize.suggest_device_type(mac, hostname, ollama_config)` (Task 3);
  `get_ollama_config()` (existing, `main.py:27`).
- Produces: `POST /api/devices/suggest-types` → JSON
  `{"suggested": int, "skipped": int, "remaining": int}`.

- [ ] **Step 1: Add the import**

Near the top of `vm/webapp/main.py`, alongside the existing `import db`:

```python
import db
import capture
import categorize
```

- [ ] **Step 2: Add the endpoint**

Add this near the other `/api/devices/...` routes (locate them with
`grep -n "api/devices" vm/webapp/main.py` — place it directly after
whichever one currently sits last, e.g. after the `/api/devices/{ip}/metadata`
handler):

```python
DEVICE_TYPE_SUGGEST_BATCH_LIMIT = 50


@app.post("/api/devices/suggest-types")
async def api_suggest_device_types():
    ollama_config = get_ollama_config()
    devices = db.device_list()
    candidates = [d for d in devices if not d.get("device_type")]

    batch = candidates[:DEVICE_TYPE_SUGGEST_BATCH_LIMIT]
    remaining = max(0, len(candidates) - len(batch))

    suggested = 0
    skipped = 0
    for device in batch:
        mac = device.get("all_ips") and _mac_for_device(device)
        device_type, source = await categorize.suggest_device_type(
            mac, device.get("hostname"), ollama_config
        )
        if device_type:
            db.set_device_type_suggestion(device["ip"], device_type, source)
            suggested += 1
        else:
            skipped += 1

    return {"suggested": suggested, "skipped": skipped, "remaining": remaining}
```

`device_list()`'s dicts don't currently carry the MAC directly (only
`all_ips`), so add this small helper right above the endpoint:

```python
def _mac_for_device(device: dict) -> str | None:
    """device_list() groups by MAC but doesn't surface it in the returned
    dict -- look it up the same way db._ip_metadata does, via
    ip_mac_mapping, for just this one IP."""
    conn = db.get_conn()
    try:
        row = conn.execute(
            "SELECT mac FROM ip_mac_mapping WHERE ip = ?", (device["ip"],)
        ).fetchone()
        return row["mac"] if row else None
    finally:
        conn.close()
```

- [ ] **Step 3: Manual verification (no test framework covers FastAPI routes in this repo)**

Run the app locally per this repo's existing dev-run convention (check
`vm/webapp/README.md` or `CLAUDE.md` for the exact command; typically
`uvicorn main:app --reload` from `vm/webapp` with `NETWATCH_DB` pointed
at a scratch sqlite file). Then:

```bash
curl -X POST http://127.0.0.1:8000/api/devices/suggest-types
```

Expected: a JSON object with `suggested`, `skipped`, `remaining` integer
keys, HTTP 200, even if `suggested` and `skipped` are both 0 (empty DB).

- [ ] **Step 4: Commit**

```bash
cd /home/user/Documents/gitlab/netwatch
git add vm/webapp/main.py
git commit -m "Add POST /api/devices/suggest-types bulk endpoint"
```

---

## Task 6: Frontend — trigger button, status line, AI-marker styling

**Files:**
- Modify: `vm/webapp/templates/clients.html`

**Interfaces:**
- Consumes: `POST /api/devices/suggest-types` (Task 5); `GET /api/devices`
  (existing, now returns `device_type_source` per device — Task 4).

- [ ] **Step 1: Add the button and status line to the client-list card header**

In `vm/webapp/templates/clients.html`, the filter bar (around line 66-73)
currently is:

```html
                <div class="p-3 border-b border-slate-700 flex flex-wrap items-center gap-2">
                    <input type="text" id="client-filter" placeholder="Filter nach Hostname oder IP..."
                           class="flex-1 min-w-[200px] max-w-sm bg-slate-800 border border-slate-600 rounded px-2 py-1 text-sm text-slate-100 focus:outline-none focus:border-cyan-500">
                    <select id="category-filter" class="bg-slate-800 border border-slate-600 rounded px-2 py-1 text-sm text-slate-100 focus:outline-none focus:border-cyan-500">
                        <option value="">Alle Kategorien</option>
                        <option value="none">– Ohne Kategorie –</option>
                    </select>
                </div>
```

Add the button + status span right after the `</select>`:

```html
                <div class="p-3 border-b border-slate-700 flex flex-wrap items-center gap-2">
                    <input type="text" id="client-filter" placeholder="Filter nach Hostname oder IP..."
                           class="flex-1 min-w-[200px] max-w-sm bg-slate-800 border border-slate-600 rounded px-2 py-1 text-sm text-slate-100 focus:outline-none focus:border-cyan-500">
                    <select id="category-filter" class="bg-slate-800 border border-slate-600 rounded px-2 py-1 text-sm text-slate-100 focus:outline-none focus:border-cyan-500">
                        <option value="">Alle Kategorien</option>
                        <option value="none">– Ohne Kategorie –</option>
                    </select>
                    <button id="suggest-types-btn" class="bg-indigo-700/80 hover:bg-indigo-600 border border-indigo-600/50 text-white text-xs px-2.5 py-1 rounded transition-colors disabled:opacity-50 disabled:cursor-not-allowed">
                        🤖 Alle unkategorisierten vorschlagen
                    </button>
                    <span id="suggest-types-status" class="text-xs text-slate-400"></span>
                </div>
```

- [ ] **Step 2: Style the AI-sourced `device_type` cell**

The `device_type` cell (around line 247) currently is:

```html
                    <td class="p-3 whitespace-nowrap text-xs text-indigo-400 editable-meta hover:bg-slate-700/50 outline-none rounded cursor-text" data-ip="${c.ip}" data-field="device_type" contenteditable="true" spellcheck="false" title="Klicken zum Bearbeiten">${c.device_type ? escapeHtml(c.device_type) : ''}</td>
```

Replace with (adds a conditional class + `✨` prefix when
`device_type_source === 'ai'`, matching the same string-building style
used a few lines above for `newBadge`):

```html
                    <td class="p-3 whitespace-nowrap text-xs text-indigo-400 editable-meta hover:bg-slate-700/50 outline-none rounded cursor-text ${c.device_type_source === 'ai' ? 'italic border border-dashed border-indigo-500/50' : ''}" data-ip="${c.ip}" data-field="device_type" contenteditable="true" spellcheck="false" title="${c.device_type_source === 'ai' ? 'KI-Vorschlag — zum Bestätigen/Ändern klicken' : 'Klicken zum Bearbeiten'}">${c.device_type ? (c.device_type_source === 'ai' ? '✨ ' : '') + escapeHtml(c.device_type) : ''}</td>
```

- [ ] **Step 3: Wire the button's click handler**

Find where other button/form listeners are registered (search for
`category-form` in the `<script>` block, near where `loadClients()` and
`loadCategories()` are called on page load). Add this function definition
near `loadClients()`:

```javascript
        async function suggestDeviceTypes() {
            const btn = document.getElementById('suggest-types-btn');
            const status = document.getElementById('suggest-types-status');
            btn.disabled = true;
            status.textContent = 'Läuft…';
            try {
                const res = await fetch('/api/devices/suggest-types', { method: 'POST' });
                const data = await res.json();
                let msg = `${data.suggested} vorgeschlagen, ${data.skipped} übersprungen`;
                if (data.remaining > 0) {
                    msg += ` — ${data.remaining} weitere, nochmal klicken`;
                }
                status.textContent = msg;
                await loadClients();
            } catch (err) {
                status.textContent = 'Fehler — siehe Konsole';
                console.error(err);
            } finally {
                btn.disabled = false;
            }
        }
```

And register the click handler alongside the other page-init wiring
(find the line that does e.g. `document.getElementById('category-form').addEventListener(...)` and add nearby):

```javascript
        document.getElementById('suggest-types-btn').addEventListener('click', suggestDeviceTypes);
```

- [ ] **Step 4: Manual verification**

Run the app locally (same as Task 5 Step 3), open `/clients` in a
browser, confirm:
- The button renders next to the category filter.
- Clicking it disables the button, shows "Läuft…", then shows a result
  count and re-renders the table.
- Any newly-filled `device_type` cells show the ✨ prefix and dashed
  border.
- Editing one of those cells (click, type, click away) removes the ✨
  styling on next render (confirm via `GET /api/devices` in devtools
  network tab that `device_type_source` is now `"manual"` for that IP).

- [ ] **Step 5: Commit**

```bash
cd /home/user/Documents/gitlab/netwatch
git add vm/webapp/templates/clients.html
git commit -m "Add bulk device-type suggestion UI to /clients"
```

---

## Task 7: Deploy via LabControl

**Files:** none (deployment step only)

- [ ] **Step 1: Push all commits**

```bash
cd /home/user/Documents/gitlab/netwatch
git push
```

- [ ] **Step 2: Run the netwatch playbook via LabControl**

Use `mcp__labcontrol__run_playbook` with `name="netwatch.yml"`,
`hosts=["netwatch"]` (or whichever host `list_hosts` shows netwatch
running on), `extra_vars={"lifecycle_action": "update"}`. Wait for the
job via `mcp__labcontrol__wait_for_job` and confirm `exit_code: 0`.

- [ ] **Step 3: Smoke-test the deployed feature**

```bash
curl -s -o /dev/null -w "%{http_code}\n" https://netwatch.internal.example.org/clients
curl -s -X POST https://netwatch.internal.example.org/api/devices/suggest-types
```

Expected: `200` for the page, and a JSON object with `suggested`/`skipped`/`remaining` for the API call.

---

## Self-Review Notes

- **Spec coverage:** §1 (schema) → Task 2. §2 (OUI) → Task 1. §3
  (pipeline) → Task 3. §4 (endpoint + manual-path wiring) → Tasks 4-5.
  §5 (frontend) → Task 6. §6 (error handling) → covered inline in Tasks
  3 (LLM try/except → `(None, None)`) and 1 (OUI load try/except → empty
  table). §7 (testing) → Tasks 1, 2, 3, 4 each ship their own test file.
- **Out-of-scope items from the spec** (category suggestion, os_name
  suggestion, background job, external OUI API) are deliberately absent
  from every task above — confirmed no task touches
  `device_categories`/`device_category_assignments`/`/api/devices/{ip}/category`
  or adds an `os_name` rule/LLM call.
- **Type/name consistency check:** `suggest_device_type` (Task 3) is
  called with `(mac, hostname, ollama_config)` in both its own test
  (Task 3 Step 5) and in `main.py` (Task 5 Step 2) — matches.
  `set_device_type_suggestion(ip, device_type, source)` matches its
  Task 4 definition and its Task 5 call site. `device_type_source` is
  the column/key name used consistently across Tasks 2, 4, and 6 (no
  `device_type_ai_source` or similar drift).
