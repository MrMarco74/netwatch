# IP/Domain Categorization & Data Source Status

**Date:** 2026-06-15
**Status:** Approved, ready for implementation plan

## Goal

On pages like `/client?ip=104.29.147.157`, allow not just whitelisting
("Known Good") but also **categorizing** external IPs/domains the way
Zscaler/Bluecoat SiteReview does (Social Media, Streaming, Advertising,
Malware, ...). Categorization should be auto-populated from external
sources where possible, with manual override always available. A new
`/sources` page shows the sync status of all external feeds Network
Watcher depends on (existing and new).

## 1. Data model (`vm/importer/schema.sql`)

```sql
-- Curated URL/IP category taxonomy (Zscaler/Bluecoat-style)
CREATE TABLE IF NOT EXISTS url_categories (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,
    color   TEXT NOT NULL
);

-- Seeded via INSERT OR IGNORE, ids 1..18:
-- 1  Advertising & Tracking   #f97316
-- 2  Social Media             #3b82f6
-- 3  Streaming & Media        #a855f7
-- 4  Gaming                   #ec4899
-- 5  Gambling                 #eab308
-- 6  Adult Content            #be123c
-- 7  Shopping & E-Commerce    #14b8a6
-- 8  News & Press             #64748b
-- 9  File Sharing             #f59e0b
-- 10 Malware & Phishing       #dc2626
-- 11 VPN & Proxy              #6366f1
-- 12 Finance & Banking        #16a34a
-- 13 Education                #0ea5e9
-- 14 Job Search               #84cc16
-- 15 Dating                   #f472b6
-- 16 Webmail & Communication  #06b6d4
-- 17 Cloud / CDN / Hosting    #94a3b8
-- 18 Religion & Associations  #a3a3a3
-- (NULL / no row = "Uncategorized")

-- Bulk domain -> category map from the UT1 feed.
-- "domain" matches the registrable domain (e.g. "facebook.com");
-- lookups walk parent domains the same way update_tranco.py does.
CREATE TABLE IF NOT EXISTS domain_category_map (
    domain      TEXT PRIMARY KEY,
    category_id INTEGER NOT NULL REFERENCES url_categories(id),
    source      TEXT NOT NULL,      -- 'ut1'
    updated_at  INTEGER NOT NULL
);

-- Status of all external feeds/syncs, surfaced on /sources.
CREATE TABLE IF NOT EXISTS feed_status (
    name             TEXT PRIMARY KEY,  -- 'ut1_categories', 'tranco', 'threat_intel', ...
    label            TEXT NOT NULL,
    last_run         INTEGER,
    last_success     INTEGER,
    record_count     INTEGER,
    status           TEXT,              -- 'ok' | 'error'
    message          TEXT,
    interval_seconds INTEGER NOT NULL
);
```

`ip_metadata` gets three new columns:

```sql
ALTER TABLE ip_metadata ADD COLUMN url_category_id INTEGER REFERENCES url_categories(id);
ALTER TABLE ip_metadata ADD COLUMN url_category_source TEXT;        -- 'manual' | 'ut1' | 'cloud_org' | 'cloudflare'
ALTER TABLE ip_metadata ADD COLUMN url_category_checked_at INTEGER; -- last Cloudflare lookup attempt (any result)
```

Rule: any row with `url_category_source = 'manual'` is never touched by
automated jobs. Setting the override to `NULL` via the API clears
`url_category_id`/`url_category_source` so automatic classification
resumes on the next `categorize_ips.py` run.

## 2. Feed importers

### `vm/importer/feed_status.py` (new, shared helper)

```python
def record_feed_status(conn, name, label, record_count, status, message, interval_seconds):
    """INSERT OR REPLACE into feed_status, called at the end of each importer job."""
```

Called from: `update_threat_intel.py`, `update_tranco.py`,
`update_category_feed.py`, `cyberpulse_mapper.py`, `snmp_mapper.py`,
`categorize_ips.py`.

### `vm/importer/update_category_feed.py` (new, daily)

- Downloads the UT1 blacklist (squidGuard format: one folder per
  category, each containing a `domains` file) from
  `dsi.ut-capitole.fr/blacklists/download/`.
- `UT1_CATEGORY_MAP: dict[str, int]` maps UT1 folder names to
  `url_categories.id`. Initial best-effort mapping (to be verified
  against the actual downloaded folder names during implementation):

  | UT1 folder(s)                                   | Curated category          |
  |--------------------------------------------------|----------------------------|
  | publicite, redirector                            | Advertising & Tracking (1) |
  | social_networks, chat                            | Social Media (2)           |
  | audio_video, radio, webradio, manga              | Streaming & Media (3)      |
  | games                                            | Gaming (4)                 |
  | gambling, arjel                                  | Gambling (5)               |
  | adult, mixed_adult, lingerie                     | Adult Content (6)          |
  | shopping                                         | Shopping & E-Commerce (7)  |
  | press, fakenews, celebrity                       | News & Press (8)           |
  | filehosting, download, warez                     | File Sharing (9)           |
  | malware, phishing, hacking, ddos, dangerous_material, stalkerware | Malware & Phishing (10) |
  | vpn, proxy, strict_redirector, doh               | VPN & Proxy (11)           |
  | bank, finance                                    | Finance & Banking (12)     |
  | education, examen_resultats                      | Education (13)             |
  | jobsearch                                        | Job Search (14)            |
  | dating                                           | Dating (15)                |
  | webmail                                          | Webmail & Communication (16) |
  | associations_religieuses, sect                   | Religion & Associations (18) |

  Folders not listed are skipped. Cloud/CDN/Hosting (17) is never
  populated from UT1 (see categorize_ips below).

- Populates `domain_category_map` (`DELETE` + bulk `INSERT`, same
  refresh pattern as `update_threat_intel.py`).
- Writes `feed_status('ut1_categories', ..., interval_seconds=86400)`.
- New systemd timer `netwatch-ut1.timer` / `.service`, daily, modeled on
  `netwatch-threat.timer`.

### `vm/importer/categorize_ips.py` (new, runs every 5 min via `analytics.py`)

For every `ip_metadata` row where `url_category_source IS NOT 'manual'`:

1. **UT1 match** — walk `domain` and parent domains against
   `domain_category_map` (same parent-domain loop as
   `update_tranco.py`). On match: `url_category_id = <mapped>`,
   `url_category_source = 'ut1'`.
2. **Cloud/CDN/Hosting heuristic** — if no UT1 match, check `org`
   (case-insensitive substring) against:
   `["amazon", "google", "microsoft", "azure", "cloudflare", "akamai",
   "fastly", "ovh", "hetzner", "digitalocean", "oracle cloud", "alibaba"]`.
   On match: `url_category_id = 17`, `url_category_source = 'cloud_org'`.
3. **Cloudflare Radar best-effort** — only if env var
   `CLOUDFLARE_RADAR_TOKEN` is set, `domain` is non-NULL,
   `url_category_id IS NULL`, and (`url_category_checked_at IS NULL` OR
   older than 7 days). Capped at 25 lookups per run (ordered by
   `updated_at DESC`, i.e. most recently active IPs first).
   - `GET https://api.cloudflare.com/client/v4/radar/ranking/domain/{domain}`
     with `Authorization: Bearer $CLOUDFLARE_RADAR_TOKEN`.
   - If response contains a `categories` array, map the first entry's
     `name` via `CLOUDFLARE_CATEGORY_MAP` (best-effort dict, refined
     during implementation against real API responses) onto a
     `url_categories.id`. On match: `url_category_source = 'cloudflare'`.
   - Always set `url_category_checked_at = now`, regardless of outcome
     (so unresolvable domains aren't retried every 5 minutes).
   - Any request error is caught, logged, and does not abort the run.
4. Rows still `url_category_id IS NULL` after all steps render as
   "Uncategorized" in the UI.

Writes `feed_status('categorize_ips', ..., interval_seconds=300)`.
Called from `analytics.py main()` alongside `snmp_mapper.main()` and
`cyberpulse_mapper.main()`, wrapped in the same try/except-and-continue
pattern.

### Cloudflare token handling

- `CLOUDFLARE_RADAR_TOKEN` is read via `os.environ.get(...)`; if unset,
  step 3 above is skipped entirely (no error).
- The provided token (`cfat_qq8...`) is **not** committed to the repo.
  `vm/systemd/netwatch-analytics.service` gets
  `EnvironmentFile=-/etc/netwatch/cloudflare.env` (the leading `-` makes
  it optional so the service still starts if the file doesn't exist).
  The actual file with `CLOUDFLARE_RADAR_TOKEN=...` is created once on
  the host, outside git.

### Existing scripts

`update_threat_intel.py`, `update_tranco.py`, `cyberpulse_mapper.py`,
`snmp_mapper.py` each get one added call to
`feed_status.record_feed_status(...)` at the end of `main()`, with
`interval_seconds` matching their existing timers (daily = 86400,
5-min analytics = 300).

## 3. API endpoints (`vm/webapp/main.py`, `vm/webapp/db.py`)

- `GET /api/url-categories` → `[{id, name, color}, ...]` (static list
  from `url_categories`, includes synthetic `{id: null, name:
  "Uncategorized", color: "#475569"}` as first entry for UI dropdowns).
- `POST /api/devices/{ip}/url-category` body `{category_id: int|null}`:
  - non-null → `UPDATE ip_metadata SET url_category_id=?,
    url_category_source='manual' WHERE ip=?`
  - null → `UPDATE ip_metadata SET url_category_id=NULL,
    url_category_source=NULL, url_category_checked_at=NULL WHERE ip=?`
- `GET /api/sources` → list of feed rows:
  ```json
  [{"name": "threat_intel", "label": "FireHOL Threat-Feeds",
    "last_run": 1234, "last_success": 1234, "record_count": 142330,
    "status": "ok"|"error"|"stale", "message": "...", "interval_seconds": 86400}]
  ```
  `status` is computed in `db.py`: `error` (if last run errored) →
  `stale` (if `now - last_success > 2 * interval_seconds`) → `ok`.
  A final synthetic row for the GeoLite2 DB is appended:
  `{"name": "geoip", "label": "GeoIP-Datenbank", "last_success":
  <mtime of GeoLite2-Country.mmdb>, "record_count": null, "status":
  "static", "interval_seconds": null}`.
- Existing `GET /api/graph`, `GET /api/graph-internal`, `GET
  /api/topology` node payloads gain `url_category_id`,
  `url_category_name`, `url_category_color` (LEFT JOIN `ip_metadata` →
  `url_categories`; null for LAN-only nodes without metadata).

## 4. UI changes

### `/client?ip=X` (`client.html`)

New info/classification card at the top of `<main>`:

```
┌─ IP / Host Info ──────────────────────────────────────────┐
│ 104.29.147.157   cdn-edge.example.com                      │
│ 🌍 US · AS13335 Cloudflare                                  │
│ [✅ Known Good ▼]   [🏷 Cloud/CDN/Hosting ▼ (auto)]         │
└─────────────────────────────────────────────────────────────┘
```

- Populated via a small new metadata fetch (e.g. extend
  `GET /api/devices` response or add `GET /api/devices/{ip}` — chosen
  during implementation based on what's cheapest given existing
  `db.py` helpers) returning `ip, hostname, domain, country, org,
  is_known_good, url_category_id, url_category_name, url_category_color,
  url_category_source`.
- "Known Good" toggle calls existing `POST /api/targets/{ip}/known-good`.
- Category dropdown lists all `url_categories` (+ "Uncategorized"),
  shows `(auto)` / `(manual)` next to the current value based on
  `url_category_source`, calls `POST /api/devices/{ip}/url-category`.

### `/targets` (`targets.html`)

- New "Kategorie" column: colored badge per row using
  `url_category_color`/`url_category_name` (or "—" if uncategorized).
- New filter dropdown next to the existing "Hide Known Good" toggle:
  "Alle Kategorien" / one entry per `url_categories` row /
  "Uncategorized". Client-side filter on the already-loaded `targets`
  array, same mechanism as the existing known-good filter.

### `/sources` (new `sources.html` + route)

Table as described in §3, one row per feed plus the GeoIP row. Status
badges: 🟢 ok, 🟡 stale, 🔴 error, ℹ️ static. Added to the nav bar
(`📡 Quellen`) across all templates, following the existing nav-link
pattern (`<a href="/sources" ...>`).

### `/` (`index.html`) and `/topology` (`topology.html`)

- New "Kategorie" filter dropdown in the header toolbar, populated from
  `GET /api/url-categories`.
- Selecting a category applies the existing `dimmed` class to all nodes
  where `url_category_id` doesn't match (same mechanism as the current
  search/port filters) and calls `cy.fit()` on the matches if useful for
  that page's existing filter behavior.
- Hover tooltip gains a `🏷 <category name>` line (colored via
  `url_category_color`), inserted alongside the existing
  threat/known-good line.
- **No changes** to node `background-color`/`border-color` functions —
  threat (red) and known-good (green) keep visual priority; category is
  surfaced via filter + tooltip only.

## 5. Systemd

- New `vm/systemd/netwatch-ut1.service` + `netwatch-ut1.timer` (daily,
  `RandomizedDelaySec=1h`, modeled on `netwatch-threat.{service,timer}`).
- `netwatch-analytics.service` gains
  `EnvironmentFile=-/etc/netwatch/cloudflare.env`.

## 6. Out of scope / explicitly deferred

- Editing/renaming the 18 curated categories via UI (fixed seed list for
  now; can become user-editable later like `device_categories` if
  needed).
- Re-categorizing on demand from `/client` (always goes through the
  5-min `categorize_ips.py` cycle, except manual overrides which apply
  immediately).
- IPv6 handling beyond whatever `ip_metadata`/`domain` already supports
  today (no special-casing added).
