# DHCP/mDNS/SSDP Fingerprinting for Device-Type Detection

**Date:** 2026-08-05
**Status:** Approved, ready for implementation plan

## Goal

Strengthen device-type identification on `/clients` beyond MAC-vendor +
hostname guessing. DHCP requests and mDNS/SSDP announcements carry much
more direct evidence of what a device is — a device that requests DHCP
option 60 `"MSFT 5.0"` or announces an `_airplay._tcp` mDNS service is
telling you what it is, not hinting at it. Neither signal is currently
parsed anywhere in netwatch's capture pipeline; this adds passive parsing
for both and wires the result into the existing AI-suggestion rule chain
as a new, higher-priority signal.

Purely passive throughout — no active probing of devices (e.g. no
fetching UPnP device-description XML over HTTP), consistent with
netwatch's existing sniffing philosophy. No DHCP option-55
fingerprint-database matching (that's Fingerbank's business model, not a
homelab feature) — only the directly-readable option 60 (vendor class)
and option 12 (DHCP hostname) fields are matched against rules; the raw
option-55 sequence is stored for future manual tuning but not matched
against anything yet.

## 1. Capture: extend `dns_sniffer.py`, not a new daemon

`vm/importer/dns_sniffer.py` already runs as `netwatch-dns.service`,
sniffing the mirror interface via scapy with BPF filter
`"udp src port 53 or arp or icmp6"`, and already has the batching/flush
machinery this needs (`UPDATE_BATCH_SIZE`, `UPDATE_INTERVAL`, a periodic
`flush()` to SQLite). Running a second scapy `sniff()` process on the same
interface would duplicate capture overhead for no benefit — extend this
one instead.

- BPF filter becomes:
  `"udp src port 53 or arp or icmp6 or udp port 67 or udp port 68 or udp port 5353 or udp port 1900"`
  (67/68 = DHCP, 5353 = mDNS, 1900 = SSDP).
- File and service name stay unchanged (`dns_sniffer.py`,
  `netwatch-dns.service`) to avoid touching the Ansible role / systemd
  unit / LabControl playbook — only the module docstring is updated to
  describe the broader scope.
- New scapy imports: `DHCP`, `BOOTP` (already bundled with scapy, no new
  dependency).

## 2. Data model (`vm/importer/schema.sql` via a new migration helper)

Same no-framework migration pattern as `device_type_schema.py` /
`categorization_schema.py` — new table via `CREATE TABLE IF NOT EXISTS`,
keyed by MAC (the stable identity `device_list()` already groups by,
falling back to hostname only when no MAC is known — this table is only
ever written when a MAC is known, since DHCP/mDNS/SSDP packets always
carry a source MAC in the Ethernet frame):

```sql
CREATE TABLE IF NOT EXISTS device_fingerprints (
    mac                 TEXT PRIMARY KEY,
    dhcp_vendor_class    TEXT,     -- option 60, e.g. "MSFT 5.0", "android-dhcp-14"
    dhcp_hostname        TEXT,     -- option 12
    dhcp_param_list      TEXT,     -- option 55, raw comma-joined sequence, stored not matched
    mdns_services         TEXT,    -- comma-joined service types seen, e.g. "_airplay._tcp,_raop._tcp"
    ssdp_device_types     TEXT,    -- comma-joined USN/NT urn device-type tokens, e.g. "MediaRenderer"
    updated_at            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_fingerprints_updated ON device_fingerprints(updated_at);
```

`vm/importer/device_fingerprint_schema.py` exposes
`ensure_device_fingerprint_schema(conn)`, called from the same places
`ensure_device_type_schema`/`ensure_categorization_schema` are called
(webapp's `db.get_conn()`, and the importer's own DB init path used by
`dns_sniffer.py` — check `dns_sniffer.py`'s `get_db_connection()` for
where it currently ensures `ip_mac_mapping` exists and mirror that).

## 3. Parsing (in `dns_sniffer.py`)

Three new packet-branches in the existing `dns_callback(packet)`,
alongside the current ARP/NDP MAC-cache branch, each writing into a new
in-memory `fingerprint_cache: dict[str, dict]` keyed by MAC (mirroring
the existing `mac_cache` pattern), flushed to `device_fingerprints` in
the existing `flush()` alongside `ip_metadata`/`ip_mac_mapping`:

- **DHCP** (`packet.haslayer(DHCP)`): walk `packet[DHCP].options` for
  tuples `("vendor_class_id", ...)` → `dhcp_vendor_class`,
  `("hostname", ...)` → `dhcp_hostname`, `("param_req_list", ...)` → join
  as comma-separated ints → `dhcp_param_list`. Source MAC from
  `packet[Ether].src`.
- **mDNS** (`packet.haslayer(DNS) and packet[UDP].dport == 5353`): for
  each PTR record in the answers, extract the service-type portion of
  the name (e.g. `_airplay._tcp.local` → `_airplay._tcp`) and add to a
  per-MAC set, joined into `mdns_services` on flush. Source MAC from the
  Ethernet frame of the announcement.
- **SSDP** (`packet.haslayer(UDP) and packet[UDP].dport == 1900`, method
  `NOTIFY`): parse the raw UDP payload as HTTP-style headers (it's
  plaintext `KEY: value\r\n` lines, no HTTP layer needed — simple
  `.split(b"\r\n")` + `.split(b":", 1)` per line), extract `NT` or `USN`,
  pull the device-type token out of
  `urn:schemas-upnp-org:device:<Type>:<version>` (e.g. `MediaRenderer`,
  `MediaServer`, `InternetGatewayDevice`, `Printer`), add to a per-MAC
  set joined into `ssdp_device_types`.

All three branches degrade silently on parse failure (malformed/partial
packets are routine on a mirror port) — wrap each in
`try/except Exception: pass`, matching this file's existing style for
packet-parsing robustness (see the existing DNS-response handling).

## 4. Rule integration (`vm/webapp/categorize.py`)

New, highest-priority matcher checked **before** the existing
OUI+hostname `RULES` table (per the chosen integration approach — one
suggestion pipeline, not a separate display):

```python
# service-type / vendor-class -> device_type, checked before RULES since
# these are direct device self-announcements, not inference from vendor+name
MDNS_SERVICE_RULES: dict[str, str] = {
    "_airplay._tcp": "Streaming-Gerät",
    "_raop._tcp": "Streaming-Gerät",
    "_googlecast._tcp": "Streaming-Gerät",
    "_ipp._tcp": "Drucker",
    "_printer._tcp": "Drucker",
    "_smb._tcp": "NAS",
    "_afpovertcp._tcp": "NAS",
    "_homekit._tcp": "Smart-Home-Gerät",
    "_spotify-connect._tcp": "Streaming-Gerät",
    "_ssh._tcp": "Computer",
}
SSDP_DEVICE_TYPE_RULES: dict[str, str] = {
    "mediarenderer": "Streaming-Gerät",
    "mediaserver": "NAS",
    "internetgatewaydevice": "Router",
    "printer": "Drucker",
}
DHCP_VENDOR_CLASS_RULES: list[tuple[str, str]] = [
    ("msft", "Computer"),          # "MSFT 5.0" etc.
    ("android-dhcp", "Smartphone"),
]


def suggest_device_type_from_fingerprint(fp: dict | None) -> str | None:
    """fp is a device_fingerprints row (or None). Checked before the
    OUI+hostname RULES table -- these are direct self-announcements."""
    if not fp:
        return None
    for service in (fp.get("mdns_services") or "").split(","):
        if service in MDNS_SERVICE_RULES:
            return MDNS_SERVICE_RULES[service]
    for dtype in (fp.get("ssdp_device_types") or "").split(","):
        if dtype.lower() in SSDP_DEVICE_TYPE_RULES:
            return SSDP_DEVICE_TYPE_RULES[dtype.lower()]
    vendor_class = (fp.get("dhcp_vendor_class") or "").lower()
    for needle, device_type in DHCP_VENDOR_CLASS_RULES:
        if needle in vendor_class:
            return device_type
    return None
```

`suggest_device_type(mac, hostname, ollama_config)` gains a new first
step: look up `device_fingerprints` by `mac` (new `db.py` helper
`get_device_fingerprint(mac) -> dict | None`), call
`suggest_device_type_from_fingerprint(fp)`; if it returns a type, return
`(type, "fingerprint")` immediately — same short-circuit-before-LLM
principle as the existing OUI+hostname rule match. Only fall through to
the existing `suggest_device_type_rule_based` / LLM fallback chain if
fingerprint matching returns `None`.

`db.set_device_type_suggestion`'s `source` parameter already accepts a
free string persisted only as `device_type_source='ai'` (per the
existing design) — no schema change needed there; `"fingerprint"` is
just a new value for that parameter, same as `"oui"`/`"llm"` today.

## 5. Testing

- `test_device_fingerprint_schema.py`: same idempotency-check pattern as
  `test_device_type_schema.py`.
- `test_dns_sniffer_fingerprint_parsing.py`: unit tests for the three new
  parse branches using hand-built scapy packets (`DHCP`/`BOOTP`,
  `DNS`/`DNSRR` with a PTR answer, raw `UDP` payload for SSDP NOTIFY) —
  no live capture needed, matches how packet-parsing logic is usually
  tested (feed a constructed packet object to the callback, assert the
  cache dict).
- `test_categorize_fingerprint_rules.py`: table-driven tests for
  `suggest_device_type_from_fingerprint` covering one hit per rule
  category (mDNS service, SSDP device type, DHCP vendor class) and the
  `None`/empty-fingerprint case.

## Out of scope (explicitly, from the brainstorm)

- DHCP option-55 (parameter-request-list) signature-database matching
  against known OS/device fingerprints (Fingerbank-style) — the raw
  sequence is captured and stored for possible future manual rule
  authoring, but nothing matches against it yet.
- Active UPnP device-description XML fetching over HTTP — SSDP parsing
  stays limited to the NOTIFY/USN header fields visible passively on the
  wire.
- A separate capture daemon — this extends the existing
  `netwatch-dns.service` process instead.
- Any change to the manual `category` (color-group) field or to
  `os_name` — unaffected by this feature, same boundary as the prior
  AI-categorization feature.
