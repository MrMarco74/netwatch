# AI-Assisted Device Categorization on /clients

**Date:** 2026-08-05
**Status:** Approved, ready for implementation plan

## Goal

On `/clients`, `device_type` (and, unlike `category`, only `device_type`)
is currently filled in by hand via an inline `contenteditable` cell. Most
devices could be classified automatically from signal already available
(MAC vendor via OUI, hostname, and — only when that's inconclusive — the
LLM already wired up for `/api/analyze`). Add a bulk "suggest" action that
fills empty `device_type` cells, clearly marked as AI-suggested so it's
visually distinct from a manually-confirmed value, and stays fully editable
like every other cell.

The user-facing `category` field (name+color, freeform per-installation
grouping) stays entirely manual — it's an organizational choice, not a
device-identification problem, and out of scope here.

## 1. Data model (`vm/importer/schema.sql` via a new migration helper)

Follow the existing no-framework migration pattern used by
`categorization_schema.py` (`ALTER TABLE ... ADD COLUMN` wrapped in
`try/except OperationalError`, idempotent, no `conn.commit()` inside the
helper).

```python
# vm/importer/device_type_schema.py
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

Called from the same place `ensure_categorization_schema` is currently
called (webapp startup / importer init — match existing call site).

- `device_type_source IS NULL` — never set (legacy rows, or never
  categorized). Renders like today, plain text, no marker.
- `device_type_source = 'ai'` — written by the bulk-suggest endpoint.
  Renders with the AI marker (see §4).
- `device_type_source = 'manual'` — written whenever a human edits the
  cell (including editing an AI suggestion). Renders like today.

## 2. OUI vendor lookup (`webapp/oui.py`)

Bundled, not fetched at runtime:

- `scripts/update_oui.py` — one-off/occasionally-rerun script. Downloads
  `https://standards-oui.ieee.org/oui/oui.txt`, parses the `(hex)` lines
  into `{"AABBCC": "Vendor Name"}`, writes `webapp/data/oui.json`
  (~30k entries, a few MB). Checked into git, not regenerated on deploy.
- `webapp/oui.py`: loads `data/oui.json` once at import time into a dict;
  `lookup_vendor(mac: str) -> str | None` normalizes the MAC, takes the
  first 3 octets, returns the vendor string or `None` if unknown/missing.

No network call, no cache table, no rate limit — matches "local table"
decision.

## 3. Suggestion pipeline (`webapp/categorize.py`)

```python
def suggest_device_type(mac: str | None, hostname: str | None) -> tuple[str | None, str | None]:
    """Returns (device_type, source) — source is 'oui' or 'llm', or (None, None)
    if nothing conclusive (including LLM unreachable)."""
```

1. **Rule-based first pass** (cheap, deterministic, no I/O beyond the
   in-memory OUI dict):
   - `lookup_vendor(mac)` → vendor string.
   - Small curated table of `(vendor_substring, hostname_pattern) ->
     device_type` rules (e.g. vendor contains "ubiquiti"/"tp-link" +
     hostname matches `switch|ap|router` → "Netzwerk-Gerät"; vendor
     "apple" + hostname matches `iphone|ipad` → "Smartphone/Tablet";
     hostname alone matches `printer|epson|brother|hp-` → "Drucker";
     `nas|synology|qnap` → "NAS"; etc. ~10-15 rules, extend later as
     patterns show up in real data — YAGNI on exhaustiveness).
   - First matching rule wins, returns `(device_type, "oui")`.
2. **LLM fallback** only if no rule matched: reuse the exact pattern from
   `main.py`'s `/api/analyze` (`get_ollama_config()`, `_ollama_headers()`,
   `POST {ollama_url}/api/chat` with `format: "json"`, `stream: False`).
   System prompt asks for a single short device-type guess (freeform, but
   the prompt lists the same example vocabulary as the rule table, as
   *guidance* not a hard enum, to keep results consistent without a rigid
   taxonomy) given vendor + hostname. On success, `(guess, "llm")`. On
   `httpx.HTTPError` or unparseable response: `(None, None)` — caller
   treats as skipped, does not raise.

## 4. Bulk endpoint + wiring into the existing manual-edit path

```
POST /api/devices/suggest-types
```

- Reuses `db.device_list()` to get all devices, filters to
  `device_type` empty/None.
- Cap at 50 devices per call (bounded request time — no background job
  infra). If more than 50 qualify, process the 50 most-recently-seen and
  return how many are left; button can just be clicked again.
- Per device: `suggest_device_type(mac, hostname)`. If it returns a type,
  write via a new `db.set_device_type_suggestion(ip, device_type,
  source)` (mirrors `set_device_metadata` but also sets
  `device_type_source`; leaves `os_name` untouched). Sequential, not
  parallel — LLM calls share one Ollama backend, no need to add
  concurrency complexity here.
- Response: `{"suggested": N, "skipped": M, "remaining": K}`.

Existing `POST /api/devices/{ip}/metadata` (the manual-edit path,
already unchanged in behavior) additionally sets
`device_type_source = 'manual'` whenever `device_type` is part of the
payload — this is the "editing an AI suggestion confirms/overrides it"
mechanic, requiring no separate accept/reject endpoint.

`db.device_list()` gains `device_type_source` in its returned dicts
(pulled from the existing `_ip_metadata()` join, one extra column).

## 5. Frontend (`templates/clients.html`)

- New button above the table: `🤖 Alle unkategorisierten vorschlagen`.
  On click: disable button, `POST /api/devices/suggest-types`, show
  count in a small status line ("12 vorgeschlagen, 2 übersprungen, 8
  weitere — nochmal klicken"), then re-fetch `/api/devices` and re-render
  (existing `renderTable()`/fetch flow, unchanged).
- `device_type` cell rendering: when `c.device_type_source === 'ai'`, add
  a dashed-border + italic style and a small `✨` prefix before the text;
  otherwise render exactly as today. The cell stays `contenteditable`;
  the existing blur-save handler is untouched (it already calls
  `POST /api/devices/{ip}/metadata`, which now also flips the source to
  `'manual'` server-side).

## 6. Error handling

- OUI JSON missing/fails to load at startup → `oui.py` logs a warning,
  `lookup_vendor()` always returns `None`; suggestion pipeline degrades
  to LLM-only (or fully skips if LLM also unavailable) rather than
  crashing the app.
- Ollama/llmproxy unreachable during a bulk run → caught per-device,
  that device counts toward `skipped`, loop continues; the whole
  endpoint never 502s because of one device's LLM failure.
- Malformed/non-JSON LLM response → same treatment as unreachable
  (skipped, logged), not surfaced as a hard error to the user.

## 7. Testing

- `test_oui.py`: `lookup_vendor()` against a couple of known-prefix
  fixtures + an unknown prefix → `None`.
- `test_categorize.py`: rule-table matches for the seeded example rules;
  a case with no rule match and a stubbed/mocked LLM call returning a
  device type; a case with the LLM call raising → `(None, None)`.
- Manual verification on the live `/clients` page after deploy (existing
  repo convention — no end-to-end browser test framework in this repo
  today).

## Out of scope (explicitly, from the brainstorm)

- Suggesting/auto-assigning the user-defined `category` (color group) —
  stays fully manual.
- Suggesting `os_name` — not addressed here; MAC/hostname signal is weak
  for OS specifically, would need traffic/port fingerprinting to do well,
  left for a future spec if it turns out to matter.
- Background/scheduled auto-suggestion job — bulk button only, per-click.
- External OUI API with caching — bundled local table instead.
