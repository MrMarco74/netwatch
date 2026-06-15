#!/usr/bin/env python3
"""Import nfcapd flow files into SQLite and prune old data.

Run periodically (every 5 minutes) via netwatch-importer.timer. Idempotent:
already-imported nfcapd files are tracked in the imported_files table and
skipped on subsequent runs.
"""
import csv
import io
import ipaddress
import os
import sqlite3
import subprocess
import time
from pathlib import Path

try:
    import geoip2.database
    from geoip2.errors import AddressNotFoundError
except ImportError:
    geoip2 = None

GEOIP_DB_PATH = Path(__file__).parent / "GeoLite2-Country.mmdb"

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))
NFCAPD_DIR = Path(os.environ.get("NETWATCH_NFCAPD_DIR", "/var/cache/nfdump"))
RETENTION_DAYS = int(os.environ.get("NETWATCH_RETENTION_DAYS", "30"))
SCHEMA_PATH = Path(__file__).parent / "schema.sql"

# nfcapd keeps writing into the currently-open file (nfcapd.current.<pid>);
# only files matching the rotated pattern and older than this are imported.
MIN_FILE_AGE_SECONDS = 360

# nfdump 1.7.x csv output ("firstSeen,duration,proto,srcAddr,srcPort,dstAddr,
# dstPort,packets,bytes,flows") gives the IANA protocol number, not a name.
PROTO_NAMES = {
    "0": "hopopt", "1": "icmp", "2": "igmp", "6": "tcp", "17": "udp",
    "58": "icmpv6", "255": "raw",
}

# Well-known multicast/broadcast destinations that show up constantly
# (mDNS, SSDP, DHCP, ...) and would otherwise never resolve via PTR.
SPECIAL_LABELS = {
    "255.255.255.255": "Broadcast",
    "224.0.0.1": "All-Hosts (IGMP)",
    "224.0.0.22": "IGMPv3",
    "224.0.0.251": "mDNS",
    "224.0.0.252": "LLMNR",
    "239.255.255.250": "SSDP",
    "ff02::fb": "mDNS",
    "ff02::1": "All-Nodes",
    "ff02::1:2": "DHCPv6",
    "ff0e::c": "SSDP",
}

# Bound the per-run reverse-DNS work: each lookup is capped at
# RESOLVE_TIMEOUT seconds and at most this many *new* IPs are resolved per run.
RESOLVE_TIMEOUT = 2
MAX_RESOLVE_PER_RUN = 50


def classify_ip(ip: str) -> str | None:
    """Static label for special/non-unicast addresses, or None if a reverse
    DNS lookup should be attempted instead."""
    if ip in SPECIAL_LABELS:
        return SPECIAL_LABELS[ip]
    addr = ipaddress.ip_address(ip)
    if addr.is_multicast:
        return "Multicast"
    if addr.is_link_local:
        return "Link-Local"
    return None


def reverse_lookup(ip: str) -> str | None:
    try:
        result = subprocess.run(
            ["getent", "hosts", ip],
            capture_output=True, text=True, timeout=RESOLVE_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return None
    parts = result.stdout.split()
    return parts[1] if len(parts) > 1 else None


def derive_mac_from_eui64(ip: str) -> str | None:
    """Reverse a SLAAC/EUI-64 IPv6 interface ID back to the underlying MAC,
    or None if the address isn't EUI-64-derived (e.g. privacy extension)."""
    addr = ipaddress.ip_address(ip)
    if addr.version != 6:
        return None
    iid = addr.packed[8:]
    if iid[3:5] != b"\xff\xfe":
        return None
    mac = bytearray(iid[:3] + iid[5:])
    mac[0] ^= 0x02  # flip universal/local bit
    return ":".join(f"{b:02x}" for b in mac)


def get_neighbor_cache() -> tuple[dict[str, str], dict[str, set[str]]]:
    """Returns (ip_to_mac, mac_to_ips) from the local IPv4/IPv6 neighbor tables."""
    ip_to_mac = {}
    mac_to_ips = {}
    for family in ["-4", "-6"]:
        try:
            result = subprocess.run(
                ["ip", family, "neigh", "show"],
                capture_output=True, text=True, timeout=RESOLVE_TIMEOUT,
            )
            for line in result.stdout.splitlines():
                parts = line.split()
                if "lladdr" in parts:
                    ip = parts[0]
                    mac = parts[parts.index("lladdr") + 1].lower()
                    ip_to_mac[ip] = mac
                    if mac not in mac_to_ips:
                        mac_to_ips[mac] = set()
                    mac_to_ips[mac].add(ip)
        except subprocess.TimeoutExpired:
            pass
    return ip_to_mac, mac_to_ips


def resolve_hostnames(conn: sqlite3.Connection) -> None:
    known = {row[0]: row[1] for row in conn.execute("SELECT ip, hostname FROM hostnames")}
    seen = set()
    for row in conn.execute("SELECT DISTINCT src_ip FROM flows"):
        seen.add(row[0])
    for row in conn.execute("SELECT DISTINCT dst_ip FROM flows"):
        seen.add(row[0])

    neigh_cache: tuple[dict[str, str], dict[str, set[str]]] | None = None
    now = int(time.time())
    
    ips_to_resolve = sorted(seen - known.keys(), key=lambda ip: (":" in ip, ip))
    
    for ip in ips_to_resolve[:MAX_RESOLVE_PER_RUN]:
        label = classify_ip(ip) or reverse_lookup(ip)
        if label is None:
            if neigh_cache is None:
                neigh_cache = get_neighbor_cache()
            
            ip_to_mac, mac_to_ips = neigh_cache
            mac = ip_to_mac.get(ip) or derive_mac_from_eui64(ip)
            
            if mac:
                for sibling_ip in mac_to_ips.get(mac, []):
                    if sibling_ip in known and known[sibling_ip]:
                        label = known[sibling_ip]
                        break
                
                if label is None:
                    for sibling_ip in mac_to_ips.get(mac, []):
                        if ":" not in sibling_ip:
                            label = reverse_lookup(sibling_ip)
                            if label:
                                break

        conn.execute(
            "INSERT OR REPLACE INTO hostnames (ip, hostname, resolved_at) VALUES (?, ?, ?)",
            (ip, label, now),
        )
        if label:
            known[ip] = label

def update_ip_metadata(conn: sqlite3.Connection) -> None:
    known = {row[0] for row in conn.execute("SELECT ip FROM ip_metadata")}
    seen = set()
    for row in conn.execute("SELECT DISTINCT src_ip FROM flows"):
        seen.add(row[0])
    for row in conn.execute("SELECT DISTINCT dst_ip FROM flows"):
        seen.add(row[0])

    new_ips = sorted(seen - known)[:MAX_RESOLVE_PER_RUN]
    if not new_ips:
        return

    threat_ips = {row[0] for row in conn.execute("SELECT ip FROM threat_ips")}
    
    reader = None
    if geoip2 and GEOIP_DB_PATH.exists():
        reader = geoip2.database.Reader(str(GEOIP_DB_PATH))

    now = int(time.time())
    rows = []
    for ip in new_ips:
        country = None
        try:
            addr = ipaddress.ip_address(ip)
            if reader and not addr.is_private and not addr.is_multicast:
                try:
                    resp = reader.country(ip)
                    country = resp.country.iso_code or resp.registered_country.iso_code
                except AddressNotFoundError:
                    pass
        except ValueError:
            pass
        
        threat_level = 2 if ip in threat_ips else 0
        
        rows.append((ip, country, None, None, None, threat_level, now))

    if reader:
        reader.close()

    conn.executemany(
        """INSERT OR REPLACE INTO ip_metadata 
           (ip, country, asn, org, domain, threat_level, updated_at) 
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        rows
    )


def parse_ts(value: str) -> int:
    """Parse nfdump CSV timestamps (e.g. '2026-06-11 10:05:00.123') to epoch seconds."""
    value = value.split(".")[0]
    return int(time.mktime(time.strptime(value, "%Y-%m-%d %H:%M:%S")))


def find_candidate_files(conn: sqlite3.Connection) -> list[Path]:
    imported = {row[0] for row in conn.execute("SELECT filename FROM imported_files")}
    candidates = []
    now = time.time()
    for path in NFCAPD_DIR.rglob("nfcapd.*"):
        if "current" in path.name:
            continue
        if str(path) in imported:
            continue
        if now - path.stat().st_mtime < MIN_FILE_AGE_SECONDS:
            continue
        candidates.append(path)
    return sorted(candidates)


def import_file(conn: sqlite3.Connection, path: Path) -> int:
    result = subprocess.run(
        ["nfdump", "-r", str(path), "-o", "csv", "-q"],
        capture_output=True, text=True, check=True,
    )
    reader = csv.DictReader(io.StringIO(result.stdout))
    rows = []
    for row in reader:
        try:
            first_seen = parse_ts(row["firstSeen"])
            proto = row["proto"].strip()
            rows.append((
                first_seen,
                first_seen + round(float(row["duration"])),
                PROTO_NAMES.get(proto, proto),
                row["srcAddr"].strip(),
                int(row["srcPort"]),
                row["dstAddr"].strip(),
                int(row["dstPort"]),
                int(row["packets"]),
                int(row["bytes"]),
                str(path),
            ))
        except (KeyError, ValueError):
            # Skip summary/total rows that nfdump appends at the end of the CSV.
            continue

    conn.executemany(
        """INSERT INTO flows
           (first_seen, last_seen, proto, src_ip, src_port, dst_ip, dst_port, packets, bytes, src_file)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        rows,
    )
    conn.execute(
        "INSERT INTO imported_files (filename, imported_at) VALUES (?, ?)",
        (str(path), int(time.time())),
    )
    return len(rows)


def prune(conn: sqlite3.Connection) -> None:
    cutoff = int(time.time()) - RETENTION_DAYS * 86400
    conn.execute("DELETE FROM flows WHERE last_seen < ?", (cutoff,))
    conn.execute("DELETE FROM imported_files WHERE imported_at < ?", (cutoff,))
    conn.execute(
        """DELETE FROM hostnames WHERE ip NOT IN (
               SELECT src_ip FROM flows UNION SELECT dst_ip FROM flows
           )"""
    )

    for path in NFCAPD_DIR.rglob("nfcapd.*"):
        if "current" in path.name:
            continue
        if path.stat().st_mtime < cutoff:
            path.unlink(missing_ok=True)


def main() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA_PATH.read_text())

    from categorization_schema import ensure_categorization_schema
    ensure_categorization_schema(conn)
    conn.commit()

    total = 0
    for path in find_candidate_files(conn):
        total += import_file(conn, path)
        conn.commit()

    resolve_hostnames(conn)
    update_ip_metadata(conn)
    conn.commit()

    prune(conn)
    conn.commit()
    conn.close()

    print(f"Imported {total} flow records.")


if __name__ == "__main__":
    main()
