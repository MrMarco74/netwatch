# DHCP/mDNS/SSDP Fingerprinting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Passively parse DHCP vendor-class/hostname, mDNS service announcements, and SSDP NOTIFY headers in the existing `dns_sniffer.py` daemon, store them per-MAC, and feed them into `categorize.py` as the highest-priority signal ahead of the existing OUI+hostname rules.

**Architecture:** One new SQLite table (`device_fingerprints`, keyed by MAC) fed by three new parsing branches inside `dns_sniffer.py`'s existing packet callback and flush cycle (same daemon, same BPF-filter/batch/flush machinery — no new process). `categorize.py` gains a new highest-priority matcher checked before the OUI+hostname rule table. `main.py`'s bulk-suggest endpoint looks the fingerprint up by MAC and passes it through.

**Tech Stack:** Python 3, scapy (`>=2.5.0`, already a pinned dependency), sqlite3 — no new dependencies.

## Global Constraints

- Purely passive — no active network requests to devices (no UPnP device-description XML fetch over HTTP).
- No DHCP option-55 (parameter-request-list) signature-database matching — only option 60 (vendor class) and option 12 (hostname) are matched against rules. The raw option-55 sequence is stored but not matched against anything.
- `dns_sniffer.py` / `netwatch-dns.service` names stay unchanged — do not touch the systemd unit or Ansible role.
- No pytest in this repo — tests are plain scripts using `assert`, run via `python3 <file>.py`.
- `category` (color-group) and `os_name` fields stay untouched — out of scope, same boundary as the prior AI-categorization feature.
- Deploy is LabControl-only (`netwatch.yml` playbook, `lifecycle_action=update`) — never hand-deploy.

---

## Task 1: `device_fingerprints` schema

**Files:**
- Create: `vm/importer/device_fingerprint_schema.py`
- Modify: `vm/webapp/db.py` (import + call in `get_conn()`, alongside `ensure_device_type_schema`)
- Test: `vm/webapp/test_device_fingerprint_schema.py`

**Interfaces:**
- Produces: `device_fingerprint_schema.ensure_device_fingerprint_schema(conn)` — called from `db.get_conn()`. After it runs, a `device_fingerprints` table exists with columns `mac, dhcp_vendor_class, dhcp_hostname, dhcp_param_list, mdns_services, ssdp_device_types, updated_at`.

- [ ] **Step 1: Write the migration module**

```python
# vm/importer/device_fingerprint_schema.py
"""Adds the device_fingerprints table (DHCP/mDNS/SSDP signals captured by
dns_sniffer.py, keyed by MAC). Same no-migration-framework pattern as
categorization_schema.py / device_type_schema.py: CREATE TABLE IF NOT
EXISTS, idempotent, caller commits."""

_DDL = """
CREATE TABLE IF NOT EXISTS device_fingerprints (
    mac                TEXT PRIMARY KEY,
    dhcp_vendor_class  TEXT,
    dhcp_hostname      TEXT,
    dhcp_param_list    TEXT,
    mdns_services      TEXT,
    ssdp_device_types  TEXT,
    updated_at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_fingerprints_updated ON device_fingerprints(updated_at);
"""


def ensure_device_fingerprint_schema(conn):
    conn.executescript(_DDL)
```

- [ ] **Step 2: Wire it into `db.get_conn()`**

In `vm/webapp/db.py`, the import block currently reads:

```python
from categorization_schema import ensure_categorization_schema, URL_CATEGORIES
from device_type_schema import ensure_device_type_schema
```

Add:

```python
from categorization_schema import ensure_categorization_schema, URL_CATEGORIES
from device_type_schema import ensure_device_type_schema
from device_fingerprint_schema import ensure_device_fingerprint_schema
```

And in `get_conn()`, change:

```python
    ensure_categorization_schema(conn)
    ensure_device_type_schema(conn)
    conn.commit()
    return conn
```

to:

```python
    ensure_categorization_schema(conn)
    ensure_device_type_schema(conn)
    ensure_device_fingerprint_schema(conn)
    conn.commit()
    return conn
```

- [ ] **Step 3: Write the test**

```python
# vm/webapp/test_device_fingerprint_schema.py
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
cols = [row[1] for row in conn.execute("PRAGMA table_info(device_fingerprints)")]
expected = {"mac", "dhcp_vendor_class", "dhcp_hostname", "dhcp_param_list",
            "mdns_services", "ssdp_device_types", "updated_at"}
assert expected.issubset(set(cols)), cols

# Idempotent: calling get_conn() again must not raise.
conn.close()
conn2 = db.get_conn()
cols2 = [row[1] for row in conn2.execute("PRAGMA table_info(device_fingerprints)")]
assert cols2.count("mac") == 1, cols2
conn2.close()

print("test_device_fingerprint_schema.py: OK")
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd vm/webapp && python3 test_device_fingerprint_schema.py` (use whatever venv has `fastapi`/etc. already installed for this repo's other tests, e.g. `.venv/bin/python3` if one exists at `vm/webapp/.venv`, or a fresh venv per the pattern used in prior plans — this test itself only needs the stdlib plus `db.py`'s own imports).
Expected: `test_device_fingerprint_schema.py: OK`

- [ ] **Step 5: Commit**

```bash
git add vm/importer/device_fingerprint_schema.py vm/webapp/db.py vm/webapp/test_device_fingerprint_schema.py
git commit -m "Add device_fingerprints schema migration"
```

---

## Task 2: DHCP capture in `dns_sniffer.py`

**Files:**
- Modify: `vm/importer/dns_sniffer.py`
- Test: `vm/importer/test_dns_sniffer_dhcp.py`

**Interfaces:**
- Produces: a module-level `fingerprint_cache: dict[str, dict]` (keyed by uppercase MAC string, e.g. `"AA:BB:CC:DD:EE:FF"`) accumulating fingerprint fields until flush; a `_handle_dhcp(packet)` function; `device_fingerprints` rows written by `flush_cache()`. Task 3 extends this same cache and flush block for mDNS/SSDP — do not restructure `flush_cache()`'s DHCP-writing SQL in a way Task 3 can't append to.

Scapy field types used below were verified by constructing and re-dissecting real packets (not assumed from documentation) — trust the exact `.decode()`/type-check logic given here rather than guessing scapy's API from memory:
- `packet[DHCP].options` is a list where option entries are `(name: str, value)` tuples (plus a bare `'end'`/`'pad'` string sometimes) — `hostname` and `vendor_class_id` values are `bytes` (need `.decode("utf-8", errors="replace")`), `param_req_list` is already `list[int]`.
- The announcing device's MAC is `packet[Ether].src`.

- [ ] **Step 1: Add new imports and the fingerprint cache**

At the top of `vm/importer/dns_sniffer.py`, the import line currently reads:

```python
from scapy.all import sniff, DNS, DNSRR, IP, IPv6, ARP, ICMPv6ND_NA, ICMPv6ND_NS, Ether
```

Change to:

```python
from scapy.all import sniff, DNS, DNSRR, IP, IPv6, ARP, ICMPv6ND_NA, ICMPv6ND_NS, Ether, DHCP, BOOTP, UDP, Raw
```

Add `import re` near the top alongside the other stdlib imports (`os`, `sqlite3`, `time`, `math`).

Just below the existing cache globals:

```python
cache = {}
mac_cache = {}
last_flush = time.time()
```

add:

```python
fingerprint_cache = {}
```

- [ ] **Step 2: Add the DHCP handler**

Add this function near `dns_callback` (above it, so it's defined before use):

```python
def _handle_dhcp(packet):
    if not packet.haslayer(Ether):
        return
    mac = packet[Ether].src.upper()
    entry = fingerprint_cache.setdefault(mac, {
        "dhcp_vendor_class": None, "dhcp_hostname": None, "dhcp_param_list": None,
        "mdns_services": set(), "ssdp_device_types": set(),
    })
    for opt in packet[DHCP].options:
        if not isinstance(opt, tuple):
            continue
        name, value = opt[0], opt[1]
        try:
            if name == "hostname" and isinstance(value, bytes):
                entry["dhcp_hostname"] = value.decode("utf-8", errors="replace")
            elif name == "vendor_class_id" and isinstance(value, bytes):
                entry["dhcp_vendor_class"] = value.decode("utf-8", errors="replace")
            elif name == "param_req_list" and isinstance(value, list):
                entry["dhcp_param_list"] = ",".join(str(v) for v in value)
        except Exception:
            pass
```

- [ ] **Step 3: Wire the handler into `dns_callback` and extend the flush gate**

The callback currently starts:

```python
def dns_callback(packet):
    global cache, mac_cache, last_flush
    
    # Process MAC Addresses via ARP and NDP
    if ARP in packet and packet[ARP].op in (1, 2):
        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc
        mac_cache[ip] = mac
    elif IPv6 in packet and (ICMPv6ND_NA in packet or ICMPv6ND_NS in packet):
        ip = packet[IPv6].src
        if Ether in packet and ip != "::":
            mac_cache[ip] = packet[Ether].src
            
    # We only care about DNS responses (qr == 1) for the rest
    if not packet.haslayer(DNS) or packet[DNS].qr == 0:
        if len(cache) >= UPDATE_BATCH_SIZE or len(mac_cache) >= UPDATE_BATCH_SIZE or (time.time() - last_flush) > UPDATE_INTERVAL:
            flush_cache()
        return
```

Change the `global` line and add a `DHCP` branch to the if/elif chain (this task only adds DHCP — Task 3 adds two more `elif` branches to this same chain right after):

```python
def dns_callback(packet):
    global cache, mac_cache, last_flush, fingerprint_cache
    
    # Process MAC Addresses via ARP and NDP
    if ARP in packet and packet[ARP].op in (1, 2):
        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc
        mac_cache[ip] = mac
    elif IPv6 in packet and (ICMPv6ND_NA in packet or ICMPv6ND_NS in packet):
        ip = packet[IPv6].src
        if Ether in packet and ip != "::":
            mac_cache[ip] = packet[Ether].src
    elif packet.haslayer(DHCP):
        _handle_dhcp(packet)
            
    # We only care about DNS responses (qr == 1) for the rest
    if not packet.haslayer(DNS) or packet[DNS].qr == 0:
        if (len(cache) >= UPDATE_BATCH_SIZE or len(mac_cache) >= UPDATE_BATCH_SIZE
                or len(fingerprint_cache) >= UPDATE_BATCH_SIZE or (time.time() - last_flush) > UPDATE_INTERVAL):
            flush_cache()
        return
```

Also add `fingerprint_cache` to the second flush-condition check near the end of `dns_callback` (the one after the regular unicast-DNS answer loop):

```python
    # Flush if we have enough records or enough time passed
    if len(cache) >= UPDATE_BATCH_SIZE or len(mac_cache) >= UPDATE_BATCH_SIZE or (time.time() - last_flush) > UPDATE_INTERVAL:
        flush_cache()
```

becomes:

```python
    # Flush if we have enough records or enough time passed
    if (len(cache) >= UPDATE_BATCH_SIZE or len(mac_cache) >= UPDATE_BATCH_SIZE
            or len(fingerprint_cache) >= UPDATE_BATCH_SIZE or (time.time() - last_flush) > UPDATE_INTERVAL):
        flush_cache()
```

- [ ] **Step 4: Write the flush logic for `device_fingerprints`**

In `flush_cache()`, the top currently reads:

```python
def flush_cache():
    global cache, mac_cache, last_flush
    if not cache and not mac_cache:
        return
```

Change to:

```python
def flush_cache():
    global cache, mac_cache, last_flush, fingerprint_cache
    if not cache and not mac_cache and not fingerprint_cache:
        return
```

Immediately after the existing `if mac_cache: ... ip_mac_mapping ...` block (before `conn.commit()` and `conn.close()`), add:

```python
        if fingerprint_cache:
            conn.execute("""CREATE TABLE IF NOT EXISTS device_fingerprints (
                mac                TEXT PRIMARY KEY,
                dhcp_vendor_class  TEXT,
                dhcp_hostname      TEXT,
                dhcp_param_list    TEXT,
                mdns_services      TEXT,
                ssdp_device_types  TEXT,
                updated_at         INTEGER NOT NULL
            )""")
            fp_rows = [
                (mac, e["dhcp_vendor_class"], e["dhcp_hostname"], e["dhcp_param_list"],
                 ",".join(sorted(e["mdns_services"])) or None,
                 ",".join(sorted(e["ssdp_device_types"])) or None,
                 now)
                for mac, e in fingerprint_cache.items()
            ]
            conn.executemany(
                """INSERT INTO device_fingerprints
                   (mac, dhcp_vendor_class, dhcp_hostname, dhcp_param_list, mdns_services, ssdp_device_types, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(mac) DO UPDATE SET
                     dhcp_vendor_class = COALESCE(excluded.dhcp_vendor_class, device_fingerprints.dhcp_vendor_class),
                     dhcp_hostname     = COALESCE(excluded.dhcp_hostname, device_fingerprints.dhcp_hostname),
                     dhcp_param_list   = COALESCE(excluded.dhcp_param_list, device_fingerprints.dhcp_param_list),
                     mdns_services     = COALESCE(excluded.mdns_services, device_fingerprints.mdns_services),
                     ssdp_device_types = COALESCE(excluded.ssdp_device_types, device_fingerprints.ssdp_device_types),
                     updated_at        = excluded.updated_at""",
                fp_rows
            )
```

This `CREATE TABLE IF NOT EXISTS` inline in `flush_cache()` mirrors the existing `ip_mac_mapping` table's creation right above it in this same file (this standalone daemon doesn't import the shared `*_schema.py` modules — Task 1's migration module is for the webapp side via `db.get_conn()`; both statements are idempotent and safe regardless of which process runs first).

Note on the `COALESCE` upsert: this merges within a single flush cycle's accumulated data against whatever was already stored, but does NOT retroactively merge `mdns_services`/`ssdp_device_types` sets *across* flush cycles (a later flush's non-empty set fully replaces the previous one, it doesn't union with it) — accepted simplification, matching this codebase's existing last-write-wins style for similar fields (e.g. `ip_metadata.domain`).

Finally, at the bottom of `flush_cache()`, change:

```python
    cache.clear()
    mac_cache.clear()
    last_flush = time.time()
```

to:

```python
    cache.clear()
    mac_cache.clear()
    fingerprint_cache.clear()
    last_flush = time.time()
```

- [ ] **Step 5: Update the BPF filter to capture DHCP**

At the bottom of the file, `main()` currently has:

```python
    # BPF filter for DNS traffic + ARP + ICMPv6 (NDP)
    sniff(iface=INTERFACE, filter="udp src port 53 or arp or icmp6", prn=dns_callback, store=0)
```

Change to:

```python
    # BPF filter for DNS traffic + ARP + ICMPv6 (NDP) + DHCP (this task)
    sniff(iface=INTERFACE, filter="udp src port 53 or arp or icmp6 or udp port 67 or udp port 68", prn=dns_callback, store=0)
```

(Task 3 extends this filter string further for mDNS/SSDP.)

- [ ] **Step 6: Write the test**

This tests `_handle_dhcp` and the flush SQL directly with a hand-built, wire-dissected packet — no live capture needed.

```python
# vm/importer/test_dns_sniffer_dhcp.py
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)
os.environ["NETWATCH_DB"] = db_path

import dns_sniffer
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, raw

# Build a realistic DHCPDISCOVER and dissect it from raw wire bytes, so
# field types (bytes vs list) match what real capture produces -- NOT
# what you'd get from just constructing layers in Python without a
# raw()/re-dissect round-trip.
pkt = (
    Ether(src="aa:bb:cc:dd:ee:ff")
    / IP()
    / UDP(sport=68, dport=67)
    / BOOTP(chaddr=b"\xaa\xbb\xcc\xdd\xee\xff")
    / DHCP(options=[
        ("message-type", "discover"),
        ("hostname", "my-test-host"),
        ("vendor_class_id", "MSFT 5.0"),
        ("param_req_list", [1, 3, 6, 15, 119, 252]),
        "end",
    ])
)
wire_pkt = Ether(raw(pkt))

dns_sniffer._handle_dhcp(wire_pkt)

entry = dns_sniffer.fingerprint_cache.get("AA:BB:CC:DD:EE:FF")
assert entry is not None, dns_sniffer.fingerprint_cache
assert entry["dhcp_hostname"] == "my-test-host", entry
assert entry["dhcp_vendor_class"] == "MSFT 5.0", entry
assert entry["dhcp_param_list"] == "1,3,6,15,119,252", entry

# Now exercise the actual flush path end-to-end against a real (temp) DB.
conn = sqlite3.connect(db_path)
conn.executescript((Path(__file__).parent / "schema.sql").read_text())
conn.commit()
conn.close()

dns_sniffer.flush_cache()

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
row = conn.execute("SELECT * FROM device_fingerprints WHERE mac = 'AA:BB:CC:DD:EE:FF'").fetchone()
conn.close()
assert row is not None, "expected a device_fingerprints row"
assert row["dhcp_hostname"] == "my-test-host", dict(row)
assert row["dhcp_vendor_class"] == "MSFT 5.0", dict(row)
assert row["dhcp_param_list"] == "1,3,6,15,119,252", dict(row)

assert dns_sniffer.fingerprint_cache == {}, "flush_cache() must clear fingerprint_cache"

os.unlink(db_path)
print("test_dns_sniffer_dhcp.py: OK")
```

- [ ] **Step 7: Run the test to verify it passes**

Run: `cd vm/importer && python3 test_dns_sniffer_dhcp.py` (needs `scapy` installed — `pip install scapy` into whatever venv/environment you're testing in if not already present; it's a hard dependency of `dns_sniffer.py` itself, already pinned in `vm/webapp/requirements.txt` as `scapy>=2.5.0` since both webapp and importer share one deployed venv).
Expected: `test_dns_sniffer_dhcp.py: OK`

- [ ] **Step 8: Commit**

```bash
git add vm/importer/dns_sniffer.py vm/importer/test_dns_sniffer_dhcp.py
git commit -m "Capture DHCP vendor-class/hostname/param-list in dns_sniffer.py"
```

---

## Task 3: mDNS + SSDP capture in `dns_sniffer.py`

**Files:**
- Modify: `vm/importer/dns_sniffer.py` (same file Task 2 touched)
- Test: `vm/importer/test_dns_sniffer_mdns_ssdp.py`

**Interfaces:**
- Consumes: `fingerprint_cache` (Task 2), the `elif` chain in `dns_callback` (Task 2 added the `DHCP` branch; this task adds two more branches to the same chain).
- Produces: `_handle_mdns(packet)`, `_handle_ssdp(packet)`, both writing into `fingerprint_cache[mac]["mdns_services"]` / `["ssdp_device_types"]` (sets, already declared with those keys by `_handle_dhcp`'s `setdefault` — these two functions use the identical `setdefault` pattern so they work whether or not a DHCP packet for that MAC was seen first).

Scapy/protocol details verified the same way as Task 2 (real packet construction + wire dissection, not assumed):
- mDNS PTR answers: `rr.type == 12`, `rr.rrname` and `rr.rdata` are both `bytes`, need `.decode("utf-8", errors="replace")`.
- SSDP is plaintext HTTP-style headers over UDP — no scapy layer for it; the payload is in `packet[Raw].load` (bytes), split on `b"\r\n"`.

- [ ] **Step 1: Add the mDNS handler**

Add near `_handle_dhcp` (Task 2):

```python
_MDNS_SERVICE_RE = re.compile(r"(_[a-zA-Z0-9-]+\._(?:tcp|udp))", re.I)


def _handle_mdns(packet):
    if not packet.haslayer(Ether) or not packet.haslayer(DNS):
        return
    mac = packet[Ether].src.upper()
    dns = packet[DNS]
    found = set()
    for i in range(dns.ancount):
        rr = dns.an[i]
        if not isinstance(rr, DNSRR) or rr.type != 12:  # PTR
            continue
        try:
            for field in (rr.rrname, rr.rdata):
                if isinstance(field, bytes):
                    text = field.decode("utf-8", errors="replace")
                    found.update(m.group(1).lower() for m in _MDNS_SERVICE_RE.finditer(text))
        except Exception:
            pass
    if found:
        entry = fingerprint_cache.setdefault(mac, {
            "dhcp_vendor_class": None, "dhcp_hostname": None, "dhcp_param_list": None,
            "mdns_services": set(), "ssdp_device_types": set(),
        })
        entry["mdns_services"].update(found)
```

Why match against both `rr.rrname` and `rr.rdata` with a regex rather than assuming one fixed structure: mDNS PTR answers appear both as direct service-type queries (`rrname` is literally `_airplay._tcp.local.`) and as `_services._dns-sd._udp.local.` meta-enumeration responses (the actual service type is in `rdata` instead) — scanning both fields with a general `_xxx._tcp`/`_xxx._udp` pattern catches either shape without needing to special-case which kind of PTR record was captured.

- [ ] **Step 2: Add the SSDP handler**

Add near `_handle_mdns`:

```python
_SSDP_DEVICE_TYPE_RE = re.compile(r"urn:schemas-upnp-org:device:([a-zA-Z0-9]+):\d+")


def _handle_ssdp(packet):
    if not packet.haslayer(Ether) or not packet.haslayer(Raw):
        return
    mac = packet[Ether].src.upper()
    try:
        payload = bytes(packet[Raw].load).decode("utf-8", errors="replace")
    except Exception:
        return
    found = set()
    for line in payload.split("\r\n"):
        upper = line.upper()
        if upper.startswith("NT:") or upper.startswith("USN:"):
            m = _SSDP_DEVICE_TYPE_RE.search(line)
            if m:
                found.add(m.group(1))
    if found:
        entry = fingerprint_cache.setdefault(mac, {
            "dhcp_vendor_class": None, "dhcp_hostname": None, "dhcp_param_list": None,
            "mdns_services": set(), "ssdp_device_types": set(),
        })
        entry["ssdp_device_types"].update(found)
```

- [ ] **Step 3: Wire both handlers into the `dns_callback` elif chain**

Task 2 left the chain looking like:

```python
    if ARP in packet and packet[ARP].op in (1, 2):
        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc
        mac_cache[ip] = mac
    elif IPv6 in packet and (ICMPv6ND_NA in packet or ICMPv6ND_NS in packet):
        ip = packet[IPv6].src
        if Ether in packet and ip != "::":
            mac_cache[ip] = packet[Ether].src
    elif packet.haslayer(DHCP):
        _handle_dhcp(packet)
            
    # We only care about DNS responses (qr == 1) for the rest
    if not packet.haslayer(DNS) or packet[DNS].qr == 0:
```

Add two more `elif` branches, and — critically — exclude mDNS (port 5353) traffic from the existing "regular unicast DNS answer" block below, since mDNS responses also have `qr == 1` and would otherwise be wrongly processed as unicast-DNS answers (polluting `ip_metadata.domain` with `.local` names and running the DGA-entropy check against them):

```python
    if ARP in packet and packet[ARP].op in (1, 2):
        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc
        mac_cache[ip] = mac
    elif IPv6 in packet and (ICMPv6ND_NA in packet or ICMPv6ND_NS in packet):
        ip = packet[IPv6].src
        if Ether in packet and ip != "::":
            mac_cache[ip] = packet[Ether].src
    elif packet.haslayer(DHCP):
        _handle_dhcp(packet)
    elif packet.haslayer(UDP) and packet[UDP].dport == 5353 and packet.haslayer(DNS):
        _handle_mdns(packet)
    elif packet.haslayer(UDP) and packet[UDP].dport == 1900:
        _handle_ssdp(packet)
            
    # We only care about unicast DNS responses (qr == 1, port 53) for the
    # rest -- explicitly exclude port 5353 (mDNS, handled above) since
    # mDNS responses also have qr==1 and would otherwise be misparsed as
    # regular DNS answers here.
    is_mdns = packet.haslayer(UDP) and packet[UDP].dport == 5353
    if not packet.haslayer(DNS) or packet[DNS].qr == 0 or is_mdns:
```

(The rest of that `if` block — the flush-condition check and `return` — stays exactly as Task 2 left it.)

- [ ] **Step 4: Extend the BPF filter**

Task 2 left `main()` with:

```python
    sniff(iface=INTERFACE, filter="udp src port 53 or arp or icmp6 or udp port 67 or udp port 68", prn=dns_callback, store=0)
```

Change to:

```python
    # BPF filter for DNS traffic + ARP + ICMPv6 (NDP) + DHCP + mDNS + SSDP
    sniff(iface=INTERFACE,
          filter="udp src port 53 or arp or icmp6 or udp port 67 or udp port 68 or udp port 5353 or udp port 1900",
          prn=dns_callback, store=0)
```

- [ ] **Step 5: Write the test**

```python
# vm/importer/test_dns_sniffer_mdns_ssdp.py
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)
os.environ["NETWATCH_DB"] = db_path

import dns_sniffer
from scapy.all import Ether, IP, UDP, DNS, DNSRR, Raw, raw

# --- mDNS: direct service-type PTR response ---
pkt = (
    Ether(src="11:22:33:44:55:66")
    / IP()
    / UDP(sport=5353, dport=5353)
    / DNS(qr=1, aa=1, an=DNSRR(
        rrname="_airplay._tcp.local.", type=12, rclass=1, ttl=120,
        rdata="LivingRoomSpeaker._airplay._tcp.local.",
    ))
)
wire_pkt = Ether(raw(pkt))
dns_sniffer._handle_mdns(wire_pkt)

entry = dns_sniffer.fingerprint_cache.get("11:22:33:44:55:66")
assert entry is not None, dns_sniffer.fingerprint_cache
assert "_airplay._tcp" in entry["mdns_services"], entry

# --- SSDP: NOTIFY with a MediaRenderer device type ---
ssdp_payload = (
    b"NOTIFY * HTTP/1.1\r\n"
    b"HOST: 239.255.255.250:1900\r\n"
    b"CACHE-CONTROL: max-age=1800\r\n"
    b"NT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
    b"NTS: ssdp:alive\r\n"
    b"USN: uuid:abcd::urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
    b"\r\n"
)
pkt2 = Ether(src="11:22:33:44:55:66") / IP() / UDP(sport=1900, dport=1900) / Raw(load=ssdp_payload)
wire_pkt2 = Ether(raw(pkt2))
dns_sniffer._handle_ssdp(wire_pkt2)

entry2 = dns_sniffer.fingerprint_cache.get("11:22:33:44:55:66")
assert "MediaRenderer" in entry2["ssdp_device_types"], entry2

# --- Flush both into the DB in one go, confirm they land in one row ---
conn = sqlite3.connect(db_path)
conn.executescript((Path(__file__).parent / "schema.sql").read_text())
conn.commit()
conn.close()

dns_sniffer.flush_cache()

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
row = conn.execute("SELECT * FROM device_fingerprints WHERE mac = '11:22:33:44:55:66'").fetchone()
conn.close()
assert row is not None
assert row["mdns_services"] == "_airplay._tcp", dict(row)
assert row["ssdp_device_types"] == "MediaRenderer", dict(row)

os.unlink(db_path)
print("test_dns_sniffer_mdns_ssdp.py: OK")
```

- [ ] **Step 6: Run the test to verify it passes**

Run: `cd vm/importer && python3 test_dns_sniffer_mdns_ssdp.py`
Expected: `test_dns_sniffer_mdns_ssdp.py: OK`

- [ ] **Step 7: Re-run Task 2's test to confirm the `dns_callback` restructuring didn't break it**

Run: `cd vm/importer && python3 test_dns_sniffer_dhcp.py`
Expected: `test_dns_sniffer_dhcp.py: OK` (this test calls `_handle_dhcp` directly, not through `dns_callback`, so it should be unaffected — running it again is a cheap regression check on the shared file).

- [ ] **Step 8: Commit**

```bash
git add vm/importer/dns_sniffer.py vm/importer/test_dns_sniffer_mdns_ssdp.py
git commit -m "Capture mDNS service announcements and SSDP device types in dns_sniffer.py"
```

---

## Task 4: `db.get_device_fingerprint()`

**Files:**
- Modify: `vm/webapp/db.py`
- Test: `vm/webapp/test_get_device_fingerprint.py`

**Interfaces:**
- Consumes: the `device_fingerprints` table (Task 1).
- Produces: `db.get_device_fingerprint(mac: str | None) -> dict | None` — used by Task 6. Returns `None` if `mac` is falsy or no row exists; otherwise a dict with keys `dhcp_vendor_class, dhcp_hostname, dhcp_param_list, mdns_services, ssdp_device_types` (each `str | None`).

- [ ] **Step 1: Add the function**

Add to `vm/webapp/db.py`, near `set_device_type_suggestion` (a logical neighbor — both are device-metadata lookups/writers added for the AI-categorization feature):

```python
def get_device_fingerprint(mac: str | None) -> dict | None:
    """DHCP/mDNS/SSDP signals captured for this MAC by dns_sniffer.py, if
    any. get_conn() always ensures device_fingerprints exists (via
    ensure_device_fingerprint_schema), so no missing-table guard is
    needed here unlike ip_mac_mapping."""
    if not mac:
        return None
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT dhcp_vendor_class, dhcp_hostname, dhcp_param_list, mdns_services, ssdp_device_types "
            "FROM device_fingerprints WHERE mac = ?",
            (mac,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()
```

- [ ] **Step 2: Write the test**

```python
# vm/webapp/test_get_device_fingerprint.py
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
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

# No MAC / no row -> None
assert db.get_device_fingerprint(None) is None
assert db.get_device_fingerprint("AA:BB:CC:DD:EE:FF") is None

conn = db.get_conn()
conn.execute(
    "INSERT INTO device_fingerprints (mac, dhcp_vendor_class, dhcp_hostname, mdns_services, updated_at) "
    "VALUES ('AA:BB:CC:DD:EE:FF', 'MSFT 5.0', 'my-host', '_airplay._tcp', ?)",
    (int(time.time()),),
)
conn.commit()
conn.close()

fp = db.get_device_fingerprint("AA:BB:CC:DD:EE:FF")
assert fp is not None
assert fp["dhcp_vendor_class"] == "MSFT 5.0", fp
assert fp["dhcp_hostname"] == "my-host", fp
assert fp["mdns_services"] == "_airplay._tcp", fp
assert fp["dhcp_param_list"] is None, fp

print("test_get_device_fingerprint.py: OK")
```

- [ ] **Step 3: Run the test to verify it passes**

Run: `cd vm/webapp && python3 test_get_device_fingerprint.py`
Expected: `test_get_device_fingerprint.py: OK`

- [ ] **Step 4: Commit**

```bash
git add vm/webapp/db.py vm/webapp/test_get_device_fingerprint.py
git commit -m "Add db.get_device_fingerprint()"
```

---

## Task 5: Fingerprint rule stage in `categorize.py`

**Files:**
- Modify: `vm/webapp/categorize.py`
- Test: `vm/webapp/test_categorize.py` (append to the existing file — do not create a new one, this extends the same rule-chain tests already there)

**Interfaces:**
- Consumes: a `fingerprint: dict | None` shaped exactly like `db.get_device_fingerprint()`'s return value (Task 4) — keys `dhcp_vendor_class, dhcp_hostname, dhcp_param_list, mdns_services, ssdp_device_types`, comma-joined strings or `None`.
- Produces: `suggest_device_type_from_fingerprint(fp: dict | None) -> str | None`. Changes `suggest_device_type`'s signature to `suggest_device_type(mac, hostname, ollama_config, fingerprint: dict | None = None) -> tuple[str | None, str | None]` — the new 4th parameter defaults to `None` so existing callers/tests that don't pass it keep working unchanged; when a fingerprint match wins, the returned source string is `"fingerprint"` (a new value alongside the existing `"oui"`/`"llm"`).

- [ ] **Step 1: Add the fingerprint rule tables and matcher function**

Add to `vm/webapp/categorize.py`, above the existing `RULES` list (so `suggest_device_type` reads top-to-bottom in priority order: fingerprint rules first, then the code below them):

```python
# Direct device self-announcements (DHCP vendor-class, mDNS service type,
# SSDP device type) -- checked before RULES/OUI+hostname since these are
# stronger evidence than inferring from vendor+name.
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
    ("msft", "Computer"),
    ("android-dhcp", "Smartphone"),
]


def suggest_device_type_from_fingerprint(fp: dict | None) -> str | None:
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

- [ ] **Step 2: Wire it into `suggest_device_type`**

The function currently reads:

```python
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

Change to:

```python
async def suggest_device_type(
    mac: str | None, hostname: str | None, ollama_config: dict, fingerprint: dict | None = None
) -> tuple[str | None, str | None]:
    fingerprint_result = suggest_device_type_from_fingerprint(fingerprint)
    if fingerprint_result:
        return fingerprint_result, "fingerprint"

    rule_result = suggest_device_type_rule_based(mac, hostname)
    if rule_result:
        return rule_result, "oui"

    vendor = lookup_vendor(mac)
    llm_result = await _suggest_device_type_llm(vendor, hostname, ollama_config)
    if llm_result:
        return llm_result, "llm"

    return None, None
```

- [ ] **Step 3: Append tests**

Add to the end of `vm/webapp/test_categorize.py` (after the existing `print("test_categorize.py (LLM fallback): OK")` line — these run as part of the same script):

```python
# --- Fingerprint rule stage (Task 5) ---

# mDNS service match
assert categorize.suggest_device_type_from_fingerprint(
    {"mdns_services": "_airplay._tcp", "ssdp_device_types": None, "dhcp_vendor_class": None}
) == "Streaming-Gerät"

# SSDP device-type match (case-insensitive)
assert categorize.suggest_device_type_from_fingerprint(
    {"mdns_services": None, "ssdp_device_types": "mediarenderer", "dhcp_vendor_class": None}
) == "Streaming-Gerät"

# DHCP vendor-class substring match
assert categorize.suggest_device_type_from_fingerprint(
    {"mdns_services": None, "ssdp_device_types": None, "dhcp_vendor_class": "MSFT 5.0"}
) == "Computer"

# No match anywhere -> None
assert categorize.suggest_device_type_from_fingerprint(
    {"mdns_services": "_something-unknown._tcp", "ssdp_device_types": "SomeOtherType", "dhcp_vendor_class": "unknown-vendor"}
) is None

# Empty/None fingerprint -> None
assert categorize.suggest_device_type_from_fingerprint(None) is None
assert categorize.suggest_device_type_from_fingerprint({}) is None

# suggest_device_type short-circuits on fingerprint match before touching
# OUI/hostname rules or the LLM -- mac/hostname below don't match any
# RULES entry, and no respx mock is registered, so this only passes if
# the fingerprint check actually wins first.
result = asyncio.run(categorize.suggest_device_type(
    "AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG,
    fingerprint={"mdns_services": "_airplay._tcp", "ssdp_device_types": None, "dhcp_vendor_class": None},
))
assert result == ("Streaming-Gerät", "fingerprint"), result

# No fingerprint (default None) -> falls through to existing rule-based path unchanged
result2 = asyncio.run(categorize.suggest_device_type("00:15:6D:11:22:33", "somehost", _FAKE_CFG))
assert result2 == ("Netzwerk-Gerät", "oui"), result2

print("test_categorize.py (fingerprint rules): OK")
```

- [ ] **Step 4: Run the full test file to verify everything passes**

Run: `cd vm/webapp && python3 test_categorize.py` (needs the same venv with `httpx`/`respx` used for this file's existing tests).
Expected: all three `OK` lines print (rule-based, LLM fallback, fingerprint rules), no assertion errors.

- [ ] **Step 5: Commit**

```bash
git add vm/webapp/categorize.py vm/webapp/test_categorize.py
git commit -m "Add fingerprint-based rule stage ahead of OUI+hostname rules"
```

---

## Task 6: Wire the endpoint + integration test

**Files:**
- Modify: `vm/webapp/main.py`
- Test: `vm/webapp/test_suggest_types_fingerprint_integration.py`

**Interfaces:**
- Consumes: `db.get_device_fingerprint(mac)` (Task 4), `categorize.suggest_device_type(mac, hostname, ollama_config, fingerprint)` (Task 5).

- [ ] **Step 1: Wire the fingerprint lookup into the endpoint**

In `vm/webapp/main.py`, the loop body inside `api_suggest_device_types()` currently reads:

```python
    for device in batch:
        mac = _mac_for_device(device)
        device_type, source = await categorize.suggest_device_type(
            mac, device.get("hostname"), ollama_config
        )
```

Change to:

```python
    for device in batch:
        mac = _mac_for_device(device)
        fingerprint = db.get_device_fingerprint(mac)
        device_type, source = await categorize.suggest_device_type(
            mac, device.get("hostname"), ollama_config, fingerprint
        )
```

- [ ] **Step 2: Write the integration test**

Follows the same `TestClient`-against-a-temp-DB pattern as `test_suggest_types_endpoint.py`, but seeds `device_fingerprints` instead of relying on the MAC-vendor OUI rule, proving the new highest-priority stage actually wins end-to-end through the real HTTP endpoint.

```python
# vm/webapp/test_suggest_types_fingerprint_integration.py
# Same TestClient-against-temp-DB pattern as test_suggest_types_endpoint.py.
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
conn.execute("CREATE TABLE IF NOT EXISTS ip_mac_mapping (ip TEXT PRIMARY KEY, mac TEXT, updated_at INTEGER)")
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path
os.environ["NETWATCH_GATEWAY_IP"] = "192.168.10.254"
os.chdir(Path(__file__).parent)

if not os.path.isdir("/opt/netwatch/captures"):
    import types
    _fake_capture = types.ModuleType("capture")
    for _name in ("start_capture", "get_status", "get_preview", "get_file_path",
                  "list_captures", "stop_capture", "delete_capture"):
        setattr(_fake_capture, _name, lambda *a, **k: None)
    import sys
    sys.modules["capture"] = _fake_capture

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

now = int(time.time())
conn = sqlite3.connect(db_path)
conn.execute(
    "INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, proto, bytes, packets, first_seen, last_seen) "
    "VALUES ('192.168.10.60', '192.168.10.254', 12345, 80, 'tcp', 100, 1, ?, ?)",
    (now, now),
)
# A MAC with NO OUI-rule match (unknown/placeholder prefix) but a
# device_fingerprints row with an mDNS AirPlay announcement -- proves the
# fingerprint stage wins even when OUI/hostname would return nothing.
conn.execute(
    "INSERT INTO ip_mac_mapping (ip, mac, updated_at) VALUES ('192.168.10.60', 'DE:AD:BE:EF:00:01', ?)",
    (now,),
)
conn.execute(
    "INSERT INTO device_fingerprints (mac, mdns_services, updated_at) VALUES ('DE:AD:BE:EF:00:01', '_airplay._tcp', ?)",
    (now,),
)
conn.commit()
conn.close()

r = client.post("/api/devices/suggest-types")
assert r.status_code == 200, r.text
data = r.json()
assert data == {"suggested": 1, "skipped": 0, "remaining": 0}, data

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
row = conn.execute(
    "SELECT device_type, device_type_source FROM ip_metadata WHERE ip = '192.168.10.60'"
).fetchone()
conn.close()
assert row is not None
assert row["device_type"] == "Streaming-Gerät", dict(row)
assert row["device_type_source"] == "ai", dict(row)

os.unlink(db_path)
print("test_suggest_types_fingerprint_integration.py: OK")
```

- [ ] **Step 3: Run the test to verify it passes**

Run: `cd vm/webapp && python3 test_suggest_types_fingerprint_integration.py`
Expected: `test_suggest_types_fingerprint_integration.py: OK`

- [ ] **Step 4: Re-run the pre-existing endpoint test to confirm no regression**

Run: `cd vm/webapp && python3 test_suggest_types_endpoint.py`
Expected: `test_suggest_types_endpoint.py: OK` (this device has no `device_fingerprints` row, so `db.get_device_fingerprint()` returns `None` and behavior is identical to before this task).

- [ ] **Step 5: Commit**

```bash
git add vm/webapp/main.py vm/webapp/test_suggest_types_fingerprint_integration.py
git commit -m "Wire fingerprint lookup into the suggest-types endpoint"
```

---

## Task 7: Deploy via LabControl

**Files:** none (deployment step only)

- [ ] **Step 1: Push all commits**

```bash
git push
```

- [ ] **Step 2: Run the netwatch playbook via LabControl**

Use `mcp__labcontrol__run_playbook` with `name="netwatch.yml"`, `hosts=["netwatch"]`, `extra_vars={"lifecycle_action": "update"}`. Wait for the job via `mcp__labcontrol__wait_for_job` and confirm `exit_code: 0`.

- [ ] **Step 3: Smoke-test the deployed feature**

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://<netwatch-host>:8080/clients
```

Expected: `200`.

Give the `dns_sniffer.py` service a few minutes to observe real DHCP/mDNS/SSDP traffic on the mirror interface, then check that fingerprints are landing:

```bash
curl -s http://<netwatch-host>:8080/api/devices | python3 -c "
import json, sys
data = json.load(sys.stdin)
print(len(data['devices']), 'total devices')
"
```

and (via the LabControl-managed host, not direct SSH) inspect `device_fingerprints` row count growing over time as a basic liveness check — this table isn't yet exposed through any API endpoint, so the check is via direct DB inspection during smoke-testing only, not something to script as a permanent health check in this task.

---

## Self-Review Notes

- **Spec coverage:** §1 (capture, extend `dns_sniffer.py`) → Tasks 2-3. §2 (schema) → Task 1. §3 (DHCP/mDNS/SSDP parsing) → Tasks 2-3. §4 (rule integration, fingerprint checked before OUI/hostname) → Task 5, wired end-to-end in Task 6. §5 (testing) → every task ships its own test(s); Task 6 additionally proves the full chain through the real HTTP endpoint. All "out of scope" items from the spec (option-55 signature-DB matching, active UPnP XML fetch, new daemon, touching `category`/`os_name`) are confirmed absent from every task above.
- **Type/name consistency check:** `suggest_device_type_from_fingerprint(fp: dict | None) -> str | None` (Task 5) is called with the exact same signature in its own tests and matches what Task 6's endpoint wiring expects from `db.get_device_fingerprint()`'s return shape (Task 4) — same five key names (`dhcp_vendor_class, dhcp_hostname, dhcp_param_list, mdns_services, ssdp_device_types`) used consistently in the schema (Task 1), the sniffer's in-memory cache shape (Task 2/3), the DB getter (Task 4), and the rule matcher (Task 5). `fingerprint_cache`'s per-MAC dict shape is defined once in `_handle_dhcp` (Task 2) via `setdefault(...)` and reused identically (same five keys, same defaults) in `_handle_mdns`/`_handle_ssdp` (Task 3) — no drift.
- **Placeholder scan:** no "TBD"/"add error handling" placeholders — every step has runnable code, and error-handling choices (e.g. `try/except Exception: pass` in parse branches, matching this file's existing style) are spelled out explicitly rather than left to the implementer's judgment.
