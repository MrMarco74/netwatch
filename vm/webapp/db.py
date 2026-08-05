import ipaddress
import os
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "importer"))
from categorization_schema import ensure_categorization_schema, URL_CATEGORIES
from device_type_schema import ensure_device_type_schema
from device_fingerprint_schema import ensure_device_fingerprint_schema

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))

GEOIP_DB_PATH_WEBAPP = Path("/opt/netwatch/importer/GeoLite2-Country.mmdb")

# Synthetic category for IPs without a curated url_category_id assignment.
UNCATEGORIZED = {"id": None, "name": "Uncategorized", "color": "#475569"}

RANGES = {
    "5m": 5 * 60,
    "1h": 60 * 60,
    "24h": 24 * 60 * 60,
    "7d": 7 * 24 * 60 * 60,
    "30d": 30 * 24 * 60 * 60,
}

# Bucket size for the traffic time series, matched to the nfcapd 5-minute
# rotation (finer buckets wouldn't add resolution below that).
BUCKET_SECONDS = {
    "5m": 30,
    "1h": 5 * 60,
    "24h": 60 * 60,
    "7d": 6 * 60 * 60,
    "30d": 24 * 60 * 60,
}

# LAN gateway (FritzBox) - the topology view treats this as the
# Internet exit point.
GATEWAY_IP = os.environ.get("NETWATCH_GATEWAY_IP", "192.168.10.1")

# Friendly names for common ports, shown alongside the port number in the UI.
PORT_NAMES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    111: "RPC", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "SMB",
    143: "IMAP", 161: "SNMP", 162: "SNMP-Trap", 179: "BGP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 546: "DHCPv6",
    547: "DHCPv6", 587: "SMTP-Submission", 631: "IPP", 853: "DNS-over-TLS",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1900: "SSDP/UPnP",
    1883: "MQTT", 2055: "NetFlow", 2375: "Docker", 2376: "Docker-TLS",
    3306: "MySQL", 3389: "RDP", 5000: "UPnP/HTTP", 5060: "SIP",
    5223: "APNs", 5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8006: "Proxmox", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8883: "MQTT-TLS", 9100: "Printer/JetDirect", 21027: "Syncthing-Discovery",
    22000: "Syncthing",
}


def port_label(port: int) -> str | None:
    return PORT_NAMES.get(port)


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # Created here (not just via importer/schema.sql) so the webapp can use
    # them right after deploy, before the next import cycle runs.
    conn.executescript(
        """CREATE TABLE IF NOT EXISTS device_categories (
               id          INTEGER PRIMARY KEY AUTOINCREMENT,
               name        TEXT NOT NULL UNIQUE,
               color       TEXT NOT NULL DEFAULT '#64748b',
               created_at  INTEGER NOT NULL
           );
           CREATE TABLE IF NOT EXISTS device_category_assignments (
               ip          TEXT PRIMARY KEY,
               category_id INTEGER NOT NULL REFERENCES device_categories(id) ON DELETE CASCADE
           );
           CREATE TABLE IF NOT EXISTS settings (
               key   TEXT PRIMARY KEY,
               value TEXT
           );"""
    )
    ensure_categorization_schema(conn)
    ensure_device_type_schema(conn)
    ensure_device_fingerprint_schema(conn)
    conn.commit()
    return conn


def range_seconds(range_key: str, start: int | None = None, end: int | None = None) -> int:
    return RANGES.get(range_key, RANGES["1h"])


def get_time_bounds(range_key: str, start: int | None = None, end: int | None = None) -> tuple[int, int]:
    if start is not None and end is not None:
        return start, end
    end_ts = int(time.time())
    start_ts = end_ts - range_seconds(range_key)
    return start_ts, end_ts


def _hostnames(conn: sqlite3.Connection) -> dict[str, str]:
    res = {}
    for row in conn.execute("SELECT ip, hostname FROM hostnames"):
        if not row["hostname"]:
            continue
        ip, hostname = row["ip"], row["hostname"]
        # Sinnvolle Auflösung für "localhost" Einträge, die nicht 127.0.0.1 sind
        if hostname == "localhost" and ip not in ("127.0.0.1", "::1"):
            if ip.startswith("172."):
                res[ip] = f"Docker ({ip})"
            elif ip.startswith("192.") or ip.startswith("10."):
                res[ip] = f"LAN Device ({ip})"
            else:
                res[ip] = f"Host ({ip})"
        else:
            res[ip] = hostname
            
    try:
        # Benutzerdefinierte Namen überschreiben alles
        for row in conn.execute("SELECT ip, hostname FROM custom_hostnames"):
            if row["hostname"]:
                res[row["ip"]] = row["hostname"]
    except sqlite3.OperationalError:
        pass
        
    return res

def _ip_metadata(conn: sqlite3.Connection) -> dict[str, dict]:
    try:
        direct = {
            row["ip"]: dict(row)
            for row in conn.execute(
                "SELECT ip, country, asn, org, domain, threat_level, is_known_good, switch_port, os_name, device_type, "
                "device_type_source, url_category_id, url_category_source FROM ip_metadata"
            )
        }
        
        names = _hostnames(conn)
        try:
            macs = {row["ip"]: row["mac"] for row in conn.execute("SELECT ip, mac FROM ip_mac_mapping")}
        except sqlite3.OperationalError:
            macs = {}
        
        # Share OS/Device type across IPs that have the same MAC or Hostname
        host_meta = {}
        mac_meta = {}
        for ip, meta in direct.items():
            name = names.get(ip)
            if name and name != ip:
                if name not in host_meta:
                    host_meta[name] = {}
                if meta.get("os_name"): host_meta[name]["os_name"] = meta["os_name"]
                if meta.get("device_type"): host_meta[name]["device_type"] = meta["device_type"]
                if meta.get("switch_port"): host_meta[name]["switch_port"] = meta["switch_port"]
                
            mac = macs.get(ip)
            if mac:
                if mac not in mac_meta:
                    mac_meta[mac] = {}
                if meta.get("os_name"): mac_meta[mac]["os_name"] = meta["os_name"]
                if meta.get("device_type"): mac_meta[mac]["device_type"] = meta["device_type"]
                if meta.get("switch_port"): mac_meta[mac]["switch_port"] = meta["switch_port"]

        def _apply_meta(ip, source_meta):
            if ip not in direct:
                direct[ip] = {"ip": ip}
            meta = direct[ip]
            if not meta.get("os_name") and source_meta.get("os_name"): meta["os_name"] = source_meta["os_name"]
            if not meta.get("device_type") and source_meta.get("device_type"): meta["device_type"] = source_meta["device_type"]
            if not meta.get("switch_port") and source_meta.get("switch_port"): meta["switch_port"] = source_meta["switch_port"]

        for ip, mac in macs.items():
            if mac in mac_meta:
                _apply_meta(ip, mac_meta[mac])
                
        for ip, name in names.items():
            if name in host_meta:
                _apply_meta(ip, host_meta[name])
                
        return direct
    except sqlite3.OperationalError:
        # Table might not exist during migration/first run
        return {}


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

def guess_app(port: int, domain: str | None, proto: str) -> str | None:
    if not domain:
        return port_label(port)
    d = domain.lower()
    if "netflix" in d: return "Netflix"
    if "youtube" in d or "googlevideo" in d: return "YouTube"
    if "spotify" in d: return "Spotify"
    if "whatsapp" in d: return "WhatsApp"
    if "facebook" in d or "fbcdn" in d: return "Facebook"
    if "amazon" in d or "aws" in d: return "Amazon/AWS"
    if "apple" in d or "icloud" in d: return "Apple Services"
    if "microsoft" in d or "windowsupdate" in d: return "Microsoft"
    return port_label(port)



def graph_data(range_key: str, start: int | None = None, end: int | None = None) -> dict:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    metadata = _ip_metadata(conn)
    url_cats = _url_categories(conn)
    rows = conn.execute(
        """SELECT src_ip, dst_ip, proto, src_port, dst_port,
                  SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flow_count
           FROM flows
           WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY src_ip, dst_ip, proto, src_port, dst_port""",
        (start_ts, end_ts),
    ).fetchall()
    conn.close()

    node_bytes: dict[str, int] = {}
    edges: dict[tuple[str, str], dict] = {}

    for row in rows:
        src, dst = row["src_ip"], row["dst_ip"]
        node_bytes[src] = node_bytes.get(src, 0) + row["bytes"]
        node_bytes[dst] = node_bytes.get(dst, 0) + row["bytes"]

        key = (src, dst)
        edge = edges.setdefault(key, {
            "bytes": 0, "packets": 0, "flow_count": 0,
            "top_proto": row["proto"], "top_port": row["dst_port"],
            "top_src_port": row["src_port"], "top_bytes": 0,
        })
        edge["bytes"] += row["bytes"]
        edge["packets"] += row["packets"]
        edge["flow_count"] += row["flow_count"]
        if row["bytes"] > edge["top_bytes"]:
            edge["top_bytes"] = row["bytes"]
            edge["top_proto"] = row["proto"]
            edge["top_port"] = row["dst_port"]
            edge["top_src_port"] = row["src_port"]

    nodes = []
    for ip, total in node_bytes.items():
        meta = metadata.get(ip, {})
        # Use domain if sniffed, else hostname, else IP
        label = meta.get("domain") or names.get(ip, ip)
        nodes.append({
            "data": {
                "id": ip, 
                "label": label, 
                "bytes": total,
                "country": meta.get("country"),
                "threat_level": meta.get("threat_level", 0),
                "is_known_good": meta.get("is_known_good", 0),
                "is_lan": is_lan(ip),
                **_url_category_fields(meta, url_cats),
            }
        })
    edge_list = [
        {"data": {
            "id": f"e{i}",
            "source": src,
            "target": dst,
            "bytes": e["bytes"],
            "packets": e["packets"],
            "flow_count": e["flow_count"],
            "proto": e["top_proto"],
            "port": e["top_port"],
            "src_port": e["top_src_port"],
        }}
        for i, ((src, dst), e) in enumerate(edges.items())
    ]

    return {"nodes": nodes, "edges": edge_list}


def port_stats(range_key: str, limit: int = 100, start: int | None = None, end: int | None = None) -> dict:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()

    def _query(column: str) -> list[dict]:
        rows = conn.execute(
            f"""SELECT proto, {column} AS port,
                       SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flow_count
                FROM flows
                WHERE last_seen >= ? AND last_seen <= ?
                GROUP BY proto, {column}
                ORDER BY bytes DESC
                LIMIT ?""",
            (start_ts, end_ts, limit),
        ).fetchall()
        return [
            {**dict(row), "service": port_label(row["port"])}
            for row in rows
        ]

    result = {"src": _query("src_port"), "dst": _query("dst_port")}
    conn.close()
    return result


def top_flows(range_key: str, limit: int = 100, device: str = None, start: int | None = None, end: int | None = None) -> list[dict]:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    names = _hostnames(conn)
    metadata = _ip_metadata(conn)
    
    if device:
        rows = conn.execute(
            """SELECT src_ip, src_port, dst_ip, dst_port, proto,
                      SUM(bytes) AS bytes, SUM(packets) AS packets,
                      MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,
                      COUNT(*) AS flow_count
               FROM flows
               WHERE last_seen >= ? AND last_seen <= ? AND (src_ip = ? OR dst_ip = ?)
               GROUP BY src_ip, src_port, dst_ip, dst_port, proto
               ORDER BY bytes DESC
               LIMIT ?""",
            (start_ts, end_ts, device, device, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT src_ip, src_port, dst_ip, dst_port, proto,
                      SUM(bytes) AS bytes, SUM(packets) AS packets,
                      MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,
                      COUNT(*) AS flow_count
               FROM flows
               WHERE last_seen >= ? AND last_seen <= ?
               GROUP BY src_ip, src_port, dst_ip, dst_port, proto
               ORDER BY bytes DESC
               LIMIT ?""",
            (start_ts, end_ts, limit),
        ).fetchall()
    conn.close()
    
    result = []
    for row in rows:
        d = dict(row)
        src_meta = metadata.get(d["src_ip"], {})
        dst_meta = metadata.get(d["dst_ip"], {})
        d["src_host"] = src_meta.get("domain") or names.get(d["src_ip"], d["src_ip"])
        d["dst_host"] = dst_meta.get("domain") or names.get(d["dst_ip"], d["dst_ip"])
        d["src_country"] = src_meta.get("country")
        d["dst_country"] = dst_meta.get("country")
        d["src_threat"] = src_meta.get("threat_level", 0)
        d["dst_threat"] = dst_meta.get("threat_level", 0)
        d["src_known_good"] = src_meta.get("is_known_good", 0)
        d["dst_known_good"] = dst_meta.get("is_known_good", 0)
        d["app"] = guess_app(d["dst_port"], dst_meta.get("domain"), d["proto"])
        result.append(d)
    return result


def internal_graph_data(range_key: str, start: int | None = None, end: int | None = None) -> dict:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    metadata = _ip_metadata(conn)
    try:
        macs = {row["ip"]: row["mac"] for row in conn.execute("SELECT ip, mac FROM ip_mac_mapping")}
    except sqlite3.OperationalError:
        macs = {}

    def get_group_key(ip):
        mac = macs.get(ip)
        name = names.get(ip, ip)
        return mac if mac else name

    rows = conn.execute(
        """SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows
           WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY src_ip, dst_ip""",
        (start_ts, end_ts),
    ).fetchall()
    conn.close()

    node_bytes = {}
    node_ips = {}
    edge_bytes = {}

    for row in rows:
        src = row["src_ip"]
        dst = row["dst_ip"]
        total = row["bytes"]

        if not is_lan(src) or not is_lan(dst):
            continue

        src_id = get_group_key(src)
        dst_id = get_group_key(dst)

        if src_id == dst_id:
            continue

        edge_key = tuple(sorted([src_id, dst_id]))
        edge_bytes[edge_key] = edge_bytes.get(edge_key, 0) + total

        node_bytes[src_id] = node_bytes.get(src_id, 0) + total
        node_ips.setdefault(src_id, set()).add(src)

        node_bytes[dst_id] = node_bytes.get(dst_id, 0) + total
        node_ips.setdefault(dst_id, set()).add(dst)

    edges = []
    for (s, t), total in edge_bytes.items():
        edges.append({"data": {"source": s, "target": t, "bytes": total}})

    nodes = []
    for node_id, total in node_bytes.items():
        ips = list(node_ips[node_id])
        ips.sort(key=lambda x: (0 if ":" not in x else 1, x))
        primary_ip = ips[0]
        
        label = names.get(primary_ip)
        if not label:
            for i in ips:
                if i in names:
                    label = names[i]
                    break
        if not label:
            label = primary_ip

        nodes.append({"data": {
            "id": node_id,
            "label": label,
            "bytes": total,
            "ip": primary_ip,
            "all_ips": ips,
            "device_type": metadata.get(primary_ip, {}).get("device_type"),
            "os_name": metadata.get(primary_ip, {}).get("os_name"),
            "switch_port": metadata.get(primary_ip, {}).get("switch_port"),
        }})

    return {"nodes": nodes, "edges": edges}

def _scope(ip: str) -> str:
    try:
        return "intern" if ipaddress.ip_address(ip).is_private else "extern"
    except ValueError:
        return "?"


def _is_device_ip(ip: str) -> bool:
    """True for "real" LAN devices: private IPv4, not the gateway itself,
    and not a subnet broadcast/network address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version != 4 or not addr.is_private:
        return False
    if str(addr) == GATEWAY_IP:
        return False
    if addr.is_multicast or addr.is_link_local:
        return False
    last_octet = str(addr).rsplit(".", 1)[-1]
    return last_octet not in ("0", "255")

def is_lan_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version == 4:
            return _is_device_ip(ip) or str(addr) == GATEWAY_IP
        else:
            return addr.is_private or addr.is_link_local or addr.is_multicast
    except ValueError:
        return False

def _is_internet_ip(ip: str) -> bool:
    """True for genuinely public addresses - excludes private, multicast,
    link-local, loopback and other reserved ranges (mDNS/SSDP/IGMP noise)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        addr.is_private or addr.is_multicast or addr.is_link_local
        or addr.is_loopback or addr.is_reserved or addr.is_unspecified
    )


def _local_ipv6_prefixes(conn: sqlite3.Connection) -> set[int]:
    prefixes = set()
    
    # 1. Any IPv6 that has a known MAC address from NDP sniffing is definitely local
    try:
        for row in conn.execute("SELECT ip FROM ip_mac_mapping"):
            try:
                addr = ipaddress.ip_address(row["ip"])
                if addr.version == 6 and not addr.is_link_local and not addr.is_multicast:
                    prefixes.add(int(addr) >> 64)
            except ValueError:
                pass
    except sqlite3.OperationalError:
        pass
        
    # 2. Any IPv6 with a local DNS suffix is definitely local
    try:
        for row in conn.execute("SELECT ip, hostname FROM hostnames"):
            if row["hostname"] and (".lan.example" in row["hostname"] or ".local" in row["hostname"]):
                try:
                    addr = ipaddress.ip_address(row["ip"])
                    if addr.version == 6 and not addr.is_link_local and not addr.is_multicast:
                        prefixes.add(int(addr) >> 64)
                except ValueError:
                    pass
    except sqlite3.OperationalError:
        pass
        
    return prefixes

_cached_v6_prefixes = None
_cached_v6_time = 0

def make_is_lan_func(conn):
    global _cached_v6_prefixes, _cached_v6_time
    import time
    now = time.time()
    if _cached_v6_prefixes is None or now - _cached_v6_time > 3600:
        _cached_v6_prefixes = _local_ipv6_prefixes(conn)
        _cached_v6_time = now

    local_v6 = _cached_v6_prefixes
    cache = {}

    def is_lan(ip: str) -> bool:
        if ip in cache: return cache[ip]
        try:
            addr = ipaddress.ip_address(ip)
            if addr.version == 4:
                res = _is_device_ip(ip) or str(addr) == GATEWAY_IP
            else:
                res = (int(addr) >> 64) in local_v6 or addr.is_private or addr.is_link_local or addr.is_multicast
        except ValueError:
            res = False
        cache[ip] = res
        return res
    return is_lan


def internet_talkers(range_key: str, limit: int = 10, device: str = None, start: int | None = None, end: int | None = None) -> list[dict]:
    """LAN devices ranked by total traffic to/from the public internet."""
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    names = _hostnames(conn)
    all_ips = _all_seen_ips(conn)
    local_v6_prefixes = _local_ipv6_prefixes(conn)

    def is_lan(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.version == 4:
            return _is_device_ip(ip)
        return (int(addr) >> 64) in local_v6_prefixes

    if device:
        rows = conn.execute(
            """SELECT src_ip, dst_ip, SUM(bytes) AS bytes
               FROM flows WHERE last_seen >= ? AND last_seen <= ? AND (src_ip = ? OR dst_ip = ?)
               GROUP BY src_ip, dst_ip""",
            (start_ts, end_ts, device, device),
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT src_ip, dst_ip, SUM(bytes) AS bytes
               FROM flows WHERE last_seen >= ? AND last_seen <= ?
               GROUP BY src_ip, dst_ip""",
            (start_ts, end_ts),
        ).fetchall()
    conn.close()

    talkers: dict[str, dict] = {}
    for row in rows:
        src, dst, b = row["src_ip"], row["dst_ip"], row["bytes"]
        if is_lan(src) and not is_lan(dst) and _is_internet_ip(dst):
            device, peer, direction = src, dst, "sent"
        elif is_lan(dst) and not is_lan(src) and _is_internet_ip(src):
            device, peer, direction = dst, src, "received"
        else:
            continue

        t = talkers.setdefault(device, {"sent": 0, "received": 0, "peers": {}})
        t[direction] += b
        t["peers"][peer] = t["peers"].get(peer, 0) + b

    result = []
    for ip, t in talkers.items():
        top_peer_ip = max(t["peers"], key=t["peers"].get)
        result.append({
            "ip": ip,
            "hostname": names.get(ip, ip),
            "sent": t["sent"],
            "received": t["received"],
            "total": t["sent"] + t["received"],
            "top_peer": names.get(top_peer_ip, top_peer_ip),
        })

    result.sort(key=lambda d: d["total"], reverse=True)
    return result[:limit]


def _all_seen_ips(conn: sqlite3.Connection) -> set[str]:
    ips = set()
    for row in conn.execute("SELECT DISTINCT src_ip FROM flows"):
        ips.add(row[0])
    for row in conn.execute("SELECT DISTINCT dst_ip FROM flows"):
        ips.add(row[0])
    return ips


def topology_data(range_key: str, start: int | None = None, end: int | None = None) -> dict:
    """Star topology: FritzBox (gateway) on one side, all known LAN devices
    on the other. Edge width = bytes exchanged directly with the gateway."""
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    names = _hostnames(conn)
    categories = {row["id"]: row for row in conn.execute("SELECT id, name, color FROM device_categories")}
    assignments = _device_category_assignments(conn)
    is_lan = make_is_lan_func(conn)
    device_ips = {ip for ip in _all_seen_ips(conn) if is_lan(ip) and str(ip) != GATEWAY_IP}
    metadata = _ip_metadata(conn)
    url_cats = _url_categories(conn)
    try:
        macs = {row["ip"]: row["mac"] for row in conn.execute("SELECT ip, mac FROM ip_mac_mapping")}
    except sqlite3.OperationalError:
        macs = {}

    def get_group_key(ip):
        mac = macs.get(ip)
        name = names.get(ip, ip)
        return mac if mac else name

    rows = conn.execute(
        """SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows
           WHERE last_seen >= ? AND last_seen <= ? AND (src_ip = ? OR dst_ip = ?)
           GROUP BY src_ip, dst_ip""",
        (start_ts, end_ts, GATEWAY_IP, GATEWAY_IP),
    ).fetchall()
    conn.close()

    groups = {}
    for ip in device_ips:
        gk = get_group_key(ip)
        groups.setdefault(gk, []).append(ip)

    ip_to_group = {}
    group_primary = {}
    for gk, ips in groups.items():
        ips.sort(key=lambda x: (0 if ":" not in x else 1, x))
        primary = ips[0]
        group_primary[gk] = primary
        for i in ips:
            ip_to_group[i] = gk

    down_bytes: dict[str, int] = {}
    up_bytes: dict[str, int] = {}
    for row in rows:
        if row["src_ip"] == GATEWAY_IP:
            other, target = row["dst_ip"], down_bytes
        else:
            other, target = row["src_ip"], up_bytes
        if other not in ip_to_group:
            continue
        gk = ip_to_group[other]
        target[gk] = target.get(gk, 0) + row["bytes"]

    edge_bytes = {
        gk: down_bytes.get(gk, 0) + up_bytes.get(gk, 0)
        for gk in groups
        if down_bytes.get(gk, 0) + up_bytes.get(gk, 0) > 0
    }

    duration = max(1, end_ts - start_ts)

    def _kbps(b: int) -> float:
        return round(b * 8 / 1000 / duration, 2)

    nodes = [{"data": {
        "id": GATEWAY_IP, "label": "FritzBox", "gateway": True, "bytes": 0,
        **_url_category_fields(metadata.get(GATEWAY_IP, {}), url_cats),
    }}]
    
    for gk in groups:
        if gk not in edge_bytes:
            continue
        primary_ip = group_primary[gk]
        ips = groups[gk]
        d, u = down_bytes.get(gk, 0), up_bytes.get(gk, 0)
        cat_id = assignments.get(primary_ip)
        cat = categories.get(cat_id) if cat_id else None
        
        label = names.get(primary_ip)
        if not label:
            for i in ips:
                if i in names:
                    label = names[i]
                    break
        if not label:
            label = primary_ip

        nodes.append({"data": {
            "id": gk, "label": label, "gateway": False,
            "bytes": edge_bytes.get(gk, 0),
            "down_bytes": d, "up_bytes": u,
            "down_kbps": _kbps(d), "up_kbps": _kbps(u),
            "category_id": cat_id,
            "category_name": cat["name"] if cat else None,
            "category_color": cat["color"] if cat else None,
            **_url_category_fields(metadata.get(primary_ip, {}), url_cats),
        }})

    edges = [
        {"data": {"id": f"gw-{gk}", "source": GATEWAY_IP, "target": gk, "bytes": b}}
        for gk, b in edge_bytes.items()
    ]

    return {"nodes": nodes, "edges": edges}

def protocol_breakdown(range_key: str, start: int | None = None, end: int | None = None) -> list[dict]:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    rows = conn.execute(
        """SELECT proto, SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flow_count
           FROM flows WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY proto ORDER BY bytes DESC""",
        (start_ts, end_ts),
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def traffic_timeseries(range_key: str, device_ip: str | None, start: int | None = None, end: int | None = None) -> dict:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    bucket = BUCKET_SECONDS.get(range_key, 300)
    conn = get_conn()

    def _series(condition: str, params: tuple) -> list[dict]:
        rows = conn.execute(
            f"""SELECT (last_seen / {bucket}) * {bucket} AS bucket, SUM(bytes) AS bytes
                FROM flows WHERE last_seen >= ? AND last_seen <= ? AND {condition}
                GROUP BY bucket ORDER BY bucket""",
            params,
        ).fetchall()
        return [dict(row) for row in rows]

    if device_ip:
        sent = _series("src_ip = ?", (start_ts, end_ts, device_ip))
        received = _series("dst_ip = ?", (start_ts, end_ts, device_ip))
    else:
        sent = _series("1=1", (start_ts, end_ts))
        received = []

    conn.close()
    return {"bucket_seconds": bucket, "sent": sent, "received": received}


def wan_traffic(range_key: str, start: int | None = None, end: int | None = None) -> dict:
    """FritzBox WAN send/receive rates over time, polled via TR-064."""
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    bucket = BUCKET_SECONDS.get(range_key, 300)
    conn = get_conn()
    rows = conn.execute(
        f"""SELECT (ts / {bucket}) * {bucket} AS bucket,
                   AVG(rate_sent) AS rate_sent, AVG(rate_received) AS rate_received
            FROM wan_traffic WHERE ts >= ? AND ts <= ?
            GROUP BY bucket ORDER BY bucket""",
        (start_ts, end_ts),
    ).fetchall()
    conn.close()
    return {"bucket_seconds": bucket, "samples": [dict(row) for row in rows]}


def _device_category_assignments(conn: sqlite3.Connection) -> dict[str, int]:
    direct = {
        row["ip"]: row["category_id"]
        for row in conn.execute("SELECT ip, category_id FROM device_category_assignments")
    }
    
    names = _hostnames(conn)
    try:
        macs = {row["ip"]: row["mac"] for row in conn.execute("SELECT ip, mac FROM ip_mac_mapping")}
    except sqlite3.OperationalError:
        macs = {}
    
    # Share category across IPs that have the same MAC or Hostname
    host_cats = {}
    mac_cats = {}
    for ip, cat_id in direct.items():
        name = names.get(ip)
        if name and name != ip:
            host_cats[name] = cat_id
        mac = macs.get(ip)
        if mac:
            mac_cats[mac] = cat_id
            
    for ip, mac in macs.items():
        if ip not in direct and mac in mac_cats:
            direct[ip] = mac_cats[mac]
            
    for ip, name in names.items():
        if ip not in direct and name in host_cats:
            direct[ip] = host_cats[name]
            
    return direct


def device_list(new_days: int = 2) -> list[dict]:
    cutoff_new = int(time.time()) - new_days * 86400
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    try:
        macs = {row["ip"]: row["mac"] for row in conn.execute("SELECT ip, mac FROM ip_mac_mapping")}
    except sqlite3.OperationalError:
        macs = {}
    categories = {row["id"]: row for row in conn.execute("SELECT id, name, color FROM device_categories")}
    assignments = _device_category_assignments(conn)
    metadata = _ip_metadata(conn)
    rows = conn.execute(
        """SELECT ip, MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen FROM (
               SELECT src_ip AS ip, first_seen, last_seen FROM flows
               UNION ALL
               SELECT dst_ip AS ip, first_seen, last_seen FROM flows
           ) GROUP BY ip"""
    ).fetchall()
    conn.close()

    groups = {}
    for row in rows:
        ip = row["ip"]
        if not is_lan(ip) or str(ip) == GATEWAY_IP:
            continue
            
        mac = macs.get(ip)
        name = names.get(ip, ip)
        group_key = mac if mac else name
        
        if group_key not in groups:
            groups[group_key] = {
                "ips": [],
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
                "is_new": row["first_seen"] >= cutoff_new
            }
        
        g = groups[group_key]
        g["ips"].append(ip)
        g["first_seen"] = min(g["first_seen"], row["first_seen"])
        g["last_seen"] = max(g["last_seen"], row["last_seen"])
        g["is_new"] = g["is_new"] and (row["first_seen"] >= cutoff_new)

    devices = []
    for g in groups.values():
        g["ips"].sort(key=lambda x: (0 if ":" not in x else 1, x))
        primary_ip = g["ips"][0]
        
        cat_id = assignments.get(primary_ip)
        cat = categories.get(cat_id) if cat_id else None
        meta = metadata.get(primary_ip, {})
        
        ip_display = primary_ip
        if len(g["ips"]) > 1:
            ip_display = f"{primary_ip} (+{len(g['ips'])-1})"
            
        devices.append({
            "ip": primary_ip,
            "ip_display": ip_display,
            "all_ips": g["ips"],
            "hostname": names.get(primary_ip, primary_ip),
            "first_seen": g["first_seen"],
            "last_seen": g["last_seen"],
            "is_new": g["is_new"],
            "category_id": cat_id,
            "category_name": cat["name"] if cat else None,
            "category_color": cat["color"] if cat else None,
            "switch_port": meta.get("switch_port"),
            "os_name": meta.get("os_name"),
            "device_type": meta.get("device_type"),
            "device_type_source": meta.get("device_type_source")
        })

    return sorted(devices, key=lambda d: d["first_seen"], reverse=True)


def list_categories() -> list[dict]:
    conn = get_conn()
    rows = conn.execute("SELECT id, name, color FROM device_categories ORDER BY name").fetchall()
    conn.close()
    return [dict(row) for row in rows]


def create_category(name: str, color: str) -> dict:
    name = name.strip()
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO device_categories (name, color, created_at) VALUES (?, ?, ?)",
        (name, color, int(time.time())),
    )
    conn.commit()
    cat_id = cur.lastrowid
    conn.close()
    return {"id": cat_id, "name": name, "color": color}


def delete_category(category_id: int):
    conn = get_conn()
    conn.execute("DELETE FROM device_category_assignments WHERE category_id = ?", (category_id,))
    conn.execute("DELETE FROM device_categories WHERE id = ?", (category_id,))
    conn.commit()
    conn.close()


def set_device_category(ip: str, category_id: int | None):
    conn = get_conn()
    if category_id is None:
        conn.execute("DELETE FROM device_category_assignments WHERE ip = ?", (ip,))
    else:
        conn.execute(
            """INSERT INTO device_category_assignments (ip, category_id) VALUES (?, ?)
               ON CONFLICT(ip) DO UPDATE SET category_id = excluded.category_id""",
            (ip, category_id),
        )
    conn.commit()
    conn.close()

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
            (mac.upper(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def analysis_summary(range_key: str, limit: int = 25, start: int | None = None, end: int | None = None) -> dict:
    """Compact summary of recent traffic, suitable as LLM prompt context."""
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    names = _hostnames(conn)

    totals = dict(conn.execute(
        """SELECT COUNT(*) AS flow_count, COALESCE(SUM(bytes), 0) AS bytes,
                  COALESCE(SUM(packets), 0) AS packets,
                  COUNT(DISTINCT src_ip) AS unique_src,
                  COUNT(DISTINCT dst_ip) AS unique_dst
           FROM flows WHERE last_seen >= ? AND last_seen <= ?""",
        (start_ts, end_ts),
    ).fetchone())

    rows = conn.execute(
        """SELECT src_ip, src_port, dst_ip, dst_port, proto,
                  SUM(bytes) AS bytes, SUM(packets) AS packets, COUNT(*) AS flow_count
           FROM flows WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY src_ip, src_port, dst_ip, dst_port, proto
           ORDER BY bytes DESC LIMIT ?""",
        (start_ts, end_ts, limit),
    ).fetchall()
    conn.close()

    top_flows = [
        {
            "src": names.get(r["src_ip"], r["src_ip"]),
            "src_ip": r["src_ip"],
            "src_port": r["src_port"],
            "src_scope": _scope(r["src_ip"]),
            "dst": names.get(r["dst_ip"], r["dst_ip"]),
            "dst_ip": r["dst_ip"],
            "dst_port": r["dst_port"],
            "dst_scope": _scope(r["dst_ip"]),
            "service": port_label(r["dst_port"]),
            "proto": r["proto"],
            "bytes": r["bytes"],
            "packets": r["packets"],
            "flow_count": r["flow_count"],
        }
        for r in rows
    ]

    ports = port_stats(range_key, limit=15)

    return {
        "range": range_key,
        "totals": totals,
        "top_flows": top_flows,
        "top_dst_ports": ports["dst"],
        "top_src_ports": ports["src"],
    }


def set_known_good(ip: str, status: int):
    conn = get_conn()
    conn.execute(
        """INSERT INTO ip_metadata (ip, is_known_good, updated_at) 
           VALUES (?, ?, ?) 
           ON CONFLICT(ip) DO UPDATE SET is_known_good=?, updated_at=?""",
        (ip, status, int(time.time()), status, int(time.time()))
    )
    conn.commit()
    conn.close()


def external_targets(range_key: str, limit: int = 100, start: int | None = None, end: int | None = None) -> list[dict]:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    metadata = _ip_metadata(conn)
    url_cats = _url_categories(conn)

    rows = conn.execute(
        """SELECT dst_ip AS ip,
                  SUM(bytes) AS bytes, SUM(packets) AS packets,
                  MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,
                  COUNT(*) AS flow_count
           FROM flows
           WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY dst_ip
           ORDER BY bytes DESC
           LIMIT ?""",
        (start_ts, end_ts, limit * 2), # Query more to filter out LAN
    ).fetchall()
    conn.close()

    result = []
    for row in rows:
        ip = row["ip"]
        if is_lan(ip) or not _is_internet_ip(ip):
            continue
            
        d = dict(row)
        meta = metadata.get(ip, {})
        d["hostname"] = meta.get("domain") or names.get(ip, ip)
        d["country"] = meta.get("country")
        d["threat_level"] = meta.get("threat_level", 0)
        d["is_known_good"] = meta.get("is_known_good", 0)
        d.update(_url_category_fields(meta, url_cats))
        result.append(d)
        
        if len(result) >= limit:
            break
            
    return result


def threat_hits(range_key: str, limit: int = 200, start: int | None = None, end: int | None = None) -> list[dict]:
    """Flows to/from IPs flagged via threat intel feeds (ip_metadata.threat_level > 0)."""
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    names = _hostnames(conn)
    metadata = _ip_metadata(conn)

    flagged_ips = {ip for ip, m in metadata.items() if m.get("threat_level", 0) > 0}
    if not flagged_ips:
        conn.close()
        return []

    rows = conn.execute(
        """SELECT src_ip, dst_ip,
                  SUM(bytes) AS bytes, SUM(packets) AS packets,
                  MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,
                  COUNT(*) AS flow_count
           FROM flows
           WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY src_ip, dst_ip
           ORDER BY last_seen DESC""",
        (start_ts, end_ts),
    ).fetchall()
    conn.close()

    result = []
    for row in rows:
        if row["dst_ip"] in flagged_ips:
            threat_ip, direction = row["dst_ip"], "outbound"
        elif row["src_ip"] in flagged_ips:
            threat_ip, direction = row["src_ip"], "inbound"
        else:
            continue

        d = dict(row)
        meta = metadata.get(threat_ip, {})
        d["threat_ip"] = threat_ip
        d["direction"] = direction
        d["hostname"] = meta.get("domain") or names.get(threat_ip, threat_ip)
        d["country"] = meta.get("country")
        result.append(d)
        if len(result) >= limit:
            break

    return result


def stats() -> dict:
    conn = get_conn()
    flow_count = conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
    last_import = conn.execute("SELECT MAX(imported_at) FROM imported_files").fetchone()[0]
    oldest = conn.execute("SELECT MIN(first_seen) FROM flows").fetchone()[0]
    conn.close()
    db_size = DB_PATH.stat().st_size if DB_PATH.exists() else 0
    return {
        "flow_count": flow_count,
        "last_import": last_import,
        "oldest_flow": oldest,
        "db_size_bytes": db_size,
    }


def internal_peers(range_key: str, device: str, limit: int = 10, start: int | None = None, end: int | None = None) -> list[dict]:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    
    rows = conn.execute(
        """SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ? AND last_seen <= ? AND (src_ip = ? OR dst_ip = ?)
           GROUP BY src_ip, dst_ip""",
        (start_ts, end_ts, device, device)
    ).fetchall()
    conn.close()

    peers = {}
    for row in rows:
        src, dst, b = row["src_ip"], row["dst_ip"], row["bytes"]
        if not is_lan(src) or not is_lan(dst):
            continue
        peer = dst if src == device else src
        if peer == device: continue
        peers[peer] = peers.get(peer, 0) + b

    result = [{"ip": ip, "hostname": names.get(ip, ip), "bytes": b} for ip, b in peers.items()]
    result.sort(key=lambda x: x["bytes"], reverse=True)
    return result[:limit]


def geo_traffic(range_key: str, start: int | None = None, end: int | None = None) -> dict:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    meta = _ip_metadata(conn)
    names = _hostnames(conn)
    rows = conn.execute(
        """SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY src_ip, dst_ip""",
        (start_ts, end_ts)
    ).fetchall()
    conn.close()

    countries = {}
    for row in rows:
        src, dst, b = row["src_ip"], row["dst_ip"], row["bytes"]
        if not is_lan(src) and is_lan(dst):
            country = meta.get(src, {}).get("country")
            target_ip = src
        elif is_lan(src) and not is_lan(dst):
            country = meta.get(dst, {}).get("country")
            target_ip = dst
        else:
            continue
        if country:
            c = countries.setdefault(country, {"bytes": 0, "targets_map": {}})
            c["bytes"] += b
            c["targets_map"][target_ip] = c["targets_map"].get(target_ip, 0) + b
            
    result = {}
    for country, data in countries.items():
        targets = [{"host": meta.get(ip, {}).get("domain") or names.get(ip, ip), "bytes": b} for ip, b in data["targets_map"].items()]
        targets.sort(key=lambda x: x["bytes"], reverse=True)
        result[country] = {
            "bytes": data["bytes"],
            "targets": targets[:7]
        }
            
    return result


def trends_daily(range_key: str = "30d", start: int | None = None, end: int | None = None) -> list[dict]:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    rows = conn.execute(
        """SELECT strftime('%Y-%m-%d', datetime(last_seen, 'unixepoch', 'localtime')) AS day,
                  src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY day, src_ip, dst_ip""",
        (start_ts, end_ts)
    ).fetchall()
    conn.close()

    daily = {}
    for row in rows:
        day, src, dst, b = row["day"], row["src_ip"], row["dst_ip"], row["bytes"]
        d = daily.setdefault(day, {"sent": 0, "received": 0})
        if is_lan(src) and not is_lan(dst):
            d["sent"] += b
        elif is_lan(dst) and not is_lan(src):
            d["received"] += b

    result = [{"day": k, "sent": v["sent"], "received": v["received"]} for k, v in sorted(daily.items())]
    return result


def trends_hourly(range_key: str = "7d", start: int | None = None, end: int | None = None) -> list[dict]:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    rows = conn.execute(
        """SELECT strftime('%Y-%m-%d %H:00', datetime(last_seen, 'unixepoch', 'localtime')) AS hour,
                  src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY hour, src_ip, dst_ip""",
        (start_ts, end_ts)
    ).fetchall()
    conn.close()

    hourly = {}
    for row in rows:
        hour, src, dst, b = row["hour"], row["src_ip"], row["dst_ip"], row["bytes"]
        d = hourly.setdefault(hour, {"sent": 0, "received": 0})
        if is_lan(src) and not is_lan(dst):
            d["sent"] += b
        elif is_lan(dst) and not is_lan(src):
            d["received"] += b

    result = [{"hour": k, "sent": v["sent"], "received": v["received"]} for k, v in sorted(hourly.items())]
    return result


def trends_top_devices(range_key: str = "30d", limit: int = 10, start: int | None = None, end: int | None = None) -> list[dict]:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    rows = conn.execute(
        """SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ? AND last_seen <= ?
           GROUP BY src_ip, dst_ip""",
        (start_ts, end_ts)
    ).fetchall()
    conn.close()

    devices = {}
    for row in rows:
        src, dst, b = row["src_ip"], row["dst_ip"], row["bytes"]
        if is_lan(src): devices[src] = devices.get(src, 0) + b
        if is_lan(dst): devices[dst] = devices.get(dst, 0) + b

    result = [{"ip": ip, "hostname": names.get(ip, ip), "bytes": b} for ip, b in devices.items()]
    result.sort(key=lambda x: x["bytes"], reverse=True)
    return result[:limit]



def country_stats(code: str, range_key: str, start: int | None = None, end: int | None = None) -> dict:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    meta = _ip_metadata(conn)

    rows = conn.execute(
        """SELECT f.src_ip, f.dst_ip, f.proto, SUM(f.bytes) AS bytes
           FROM flows f
           LEFT JOIN ip_metadata m1 ON f.src_ip = m1.ip
           LEFT JOIN ip_metadata m2 ON f.dst_ip = m2.ip
           WHERE f.last_seen >= ? AND last_seen <= ? AND (m1.country = ? OR m2.country = ?)
           GROUP BY f.src_ip, f.dst_ip, f.proto""",
        (start_ts, end_ts, code, code)
    ).fetchall()
    conn.close()

    lan_devices = {}
    targets = {}
    protos = {}

    for row in rows:
        src, dst, proto, b = row["src_ip"], row["dst_ip"], row["proto"], row["bytes"]
        if is_lan(src) and not is_lan(dst):
            dev, peer = src, dst
        elif is_lan(dst) and not is_lan(src):
            dev, peer = dst, src
        else:
            continue
            
        lan_devices[dev] = lan_devices.get(dev, 0) + b
        targets[peer] = targets.get(peer, 0) + b
        protos[proto] = protos.get(proto, 0) + b

    lan_res = [{"ip": ip, "hostname": names.get(ip, ip), "bytes": b} for ip, b in lan_devices.items()]
    lan_res.sort(key=lambda x: x["bytes"], reverse=True)
    
    tgt_res = [{"ip": ip, "host": meta.get(ip, {}).get("domain") or names.get(ip, ip), "bytes": b} for ip, b in targets.items()]
    tgt_res.sort(key=lambda x: x["bytes"], reverse=True)
    
    prt_res = [{"proto": p, "bytes": b} for p, b in protos.items()]
    prt_res.sort(key=lambda x: x["bytes"], reverse=True)

    return {
        "lan_devices": lan_res[:10],
        "targets": tgt_res[:10],
        "protocols": prt_res[:10]
    }


def country_flows(code: str, range_key: str, limit: int = 100, start: int | None = None, end: int | None = None) -> dict:
    start_ts, end_ts = get_time_bounds(range_key, start, end)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    meta = _ip_metadata(conn)

    rows = conn.execute(
        """SELECT f.*
           FROM flows f
           LEFT JOIN ip_metadata m1 ON f.src_ip = m1.ip
           LEFT JOIN ip_metadata m2 ON f.dst_ip = m2.ip
           WHERE f.last_seen >= ? AND last_seen <= ? AND (m1.country = ? OR m2.country = ?)
           ORDER BY f.last_seen DESC LIMIT ?""",
        (start_ts, end_ts, code, code, limit)
    ).fetchall()
    conn.close()

    result = []
    for row in rows:
        src = row["src_ip"]
        dst = row["dst_ip"]
        if is_lan(src) and not is_lan(dst):
            lan_ip = src
            country_ip = dst
            direction = "out"
        elif is_lan(dst) and not is_lan(src):
            lan_ip = dst
            country_ip = src
            direction = "in"
        else:
            lan_ip = src
            country_ip = dst
            direction = "out"

        result.append({
            "last_seen": row["last_seen"],
            "lan_host": meta.get(lan_ip, {}).get("domain") or names.get(lan_ip, lan_ip),
            "country_host": meta.get(country_ip, {}).get("domain") or names.get(country_ip, country_ip),
            "proto": row["proto"],
            "bytes": row["bytes"],
            "direction": direction,
            "app": port_label(row["dst_port"]) or port_label(row["src_port"]) or row["proto"].upper(),
        })
    return {"flows": result}


def get_known_good_rules() -> list[dict]:
    try:
        conn = get_conn()
        rows = conn.execute("SELECT * FROM known_good_rules ORDER BY created_at DESC").fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except sqlite3.OperationalError:
        return []

def add_known_good_rule(source_ip: str | None, dest_ip: str | None, dest_port: int | None, service: str | None, time_schedule: str | None, ai_suggested: int = 0) -> int:
    conn = get_conn()
    cur = conn.execute(
        """INSERT INTO known_good_rules (source_ip, dest_ip, dest_port, service, time_schedule, is_active, ai_suggested, created_at)
           VALUES (?, ?, ?, ?, ?, 1, ?, ?)""",
        (source_ip, dest_ip, dest_port, service, time_schedule, ai_suggested, int(time.time()))
    )
    conn.commit()
    rule_id = cur.lastrowid
    conn.close()
    return rule_id

def delete_known_good_rule(rule_id: int) -> bool:
    conn = get_conn()
    cur = conn.execute("DELETE FROM known_good_rules WHERE id = ?", (rule_id,))
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted

def toggle_known_good_rule(rule_id: int, is_active: int) -> bool:
    conn = get_conn()
    cur = conn.execute("UPDATE known_good_rules SET is_active = ? WHERE id = ?", (is_active, rule_id))
    updated = cur.rowcount > 0
    conn.commit()
    conn.close()
    return updated


def get_setting(key: str, default: str | None = None) -> str | None:
    conn = get_conn()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default


def set_setting(key: str, value: str | None) -> None:
    conn = get_conn()
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
    conn.commit()
    conn.close()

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


def alerts_aggregated(hours: int, bucket_minutes: int) -> list[dict]:
    import time
    conn = get_conn()
    now = int(time.time())
    cutoff = now - (hours * 3600)
    cycle_secs = bucket_minutes * 60
    
    # Bucket calculation: cutoff + ((timestamp - cutoff) / cycle_secs) * cycle_secs
    # SQLite math: cutoff + ((timestamp - cutoff) / cycle_secs) * cycle_secs
    query = f"""
        SELECT 
            {cutoff} + ((timestamp - {cutoff}) / {cycle_secs}) * {cycle_secs} AS bucket_start,
            source,
            severity,
            COUNT(*) as count
        FROM security_alerts
        WHERE timestamp >= {cutoff}
        GROUP BY bucket_start, source, severity
    """
    
    rows = conn.execute(query).fetchall()
    conn.close()
    
    results = []
    for r in rows:
        results.append({
            "bucket_start": r[0],
            "source": r[1],
            "severity": r[2],
            "count": r[3]
        })
    return results
