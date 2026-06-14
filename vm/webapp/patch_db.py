import re

with open("db.py", "r") as f:
    content = f.read()

# 1. Update flows_data
content = re.sub(
    r"def flows_data\(range_key: str, limit: int = 100\) -> dict:",
    "def flows_data(range_key: str, limit: int = 100, device: str = None) -> dict:",
    content
)
content = re.sub(
    r"           WHERE last_seen >= \?\n           ORDER BY last_seen DESC LIMIT \?\"\"\",\n        \(cutoff, limit\),",
    """           WHERE last_seen >= ?
           {dev_filter}
           ORDER BY last_seen DESC LIMIT ?\"\"\",
        (cutoff, limit) if not device else (cutoff, device, device, limit),""",
    content
)
content = content.replace("{dev_filter}", "AND (src_ip = ? OR dst_ip = ?)" )

# 2. Update protocol_stats
content = re.sub(
    r"def protocol_stats\(range_key: str\) -> dict:",
    "def protocol_stats(range_key: str, device: str = None) -> dict:",
    content
)
content = re.sub(
    r"        \"\"\"SELECT proto, SUM\(bytes\) AS bytes\n           FROM flows WHERE last_seen >= \?\n           GROUP BY proto ORDER BY bytes DESC\"\"\",\n        \(cutoff,\)",
    """        \"\"\"SELECT proto, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ? {dev_filter}
           GROUP BY proto ORDER BY bytes DESC\"\"\",
        (cutoff,) if not device else (cutoff, device, device)""",
    content
)
content = content.replace("{dev_filter}", "AND (src_ip = ? OR dst_ip = ?)" )

# 3. Update internet_talkers
content = re.sub(
    r"def internet_talkers\(range_key: str, limit: int = 10\) -> list\[dict\]:",
    "def internet_talkers(range_key: str, limit: int = 10, device: str = None) -> list[dict]:",
    content
)
content = re.sub(
    r"        \"\"\"SELECT src_ip, dst_ip, SUM\(bytes\) AS bytes\n           FROM flows WHERE last_seen >= \?\n           GROUP BY src_ip, dst_ip\"\"\",\n        \(cutoff,\),",
    """        \"\"\"SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ? {dev_filter}
           GROUP BY src_ip, dst_ip\"\"\",
        (cutoff,) if not device else (cutoff, device, device),""",
    content
)
content = content.replace("{dev_filter}", "AND (src_ip = ? OR dst_ip = ?)" )


# Add new functions at the end
new_funcs = """

def internal_peers(range_key: str, device: str, limit: int = 10) -> list[dict]:
    cutoff = int(time.time()) - range_seconds(range_key)
    conn = get_conn()
    names = _hostnames(conn)
    
    rows = conn.execute(
        \"\"\"SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ? AND (src_ip = ? OR dst_ip = ?)
           GROUP BY src_ip, dst_ip\"\"\",
        (cutoff, device, device)
    ).fetchall()
    conn.close()

    peers = {}
    for row in rows:
        src, dst, b = row["src_ip"], row["dst_ip"], row["bytes"]
        if not is_lan_ip(src) or not is_lan_ip(dst):
            continue
        peer = dst if src == device else src
        if peer == device: continue
        peers[peer] = peers.get(peer, 0) + b

    result = [{"ip": ip, "hostname": names.get(ip, ip), "bytes": b} for ip, b in peers.items()]
    result.sort(key=lambda x: x["bytes"], reverse=True)
    return result[:limit]


def geo_traffic(range_key: str) -> dict:
    cutoff = int(time.time()) - range_seconds(range_key)
    conn = get_conn()
    meta = _ip_metadata(conn)
    rows = conn.execute(
        \"\"\"SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ?
           GROUP BY src_ip, dst_ip\"\"\",
        (cutoff,)
    ).fetchall()
    conn.close()

    countries = {}
    for row in rows:
        src, dst, b = row["src_ip"], row["dst_ip"], row["bytes"]
        if not is_lan_ip(src) and is_lan_ip(dst):
            country = meta.get(src, {}).get("country")
        elif is_lan_ip(src) and not is_lan_ip(dst):
            country = meta.get(dst, {}).get("country")
        else:
            continue
        if country:
            countries[country] = countries.get(country, 0) + b
            
    return countries


def trends_daily(days: int = 30) -> list[dict]:
    cutoff = int(time.time()) - (days * 86400)
    conn = get_conn()
    rows = conn.execute(
        \"\"\"SELECT strftime('%Y-%m-%d', datetime(last_seen, 'unixepoch', 'localtime')) AS day,
                  src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ?
           GROUP BY day, src_ip, dst_ip\"\"\",
        (cutoff,)
    ).fetchall()
    conn.close()

    daily = {}
    for row in rows:
        day, src, dst, b = row["day"], row["src_ip"], row["dst_ip"], row["bytes"]
        d = daily.setdefault(day, {"sent": 0, "received": 0})
        if is_lan_ip(src) and not is_lan_ip(dst):
            d["sent"] += b
        elif is_lan_ip(dst) and not is_lan_ip(src):
            d["received"] += b

    result = [{"day": k, "sent": v["sent"], "received": v["received"]} for k, v in sorted(daily.items())]
    return result


def trends_hourly(days: int = 7) -> list[dict]:
    cutoff = int(time.time()) - (days * 86400)
    conn = get_conn()
    rows = conn.execute(
        \"\"\"SELECT strftime('%Y-%m-%d %H:00', datetime(last_seen, 'unixepoch', 'localtime')) AS hour,
                  src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ?
           GROUP BY hour, src_ip, dst_ip\"\"\",
        (cutoff,)
    ).fetchall()
    conn.close()

    hourly = {}
    for row in rows:
        hour, src, dst, b = row["hour"], row["src_ip"], row["dst_ip"], row["bytes"]
        d = hourly.setdefault(hour, {"sent": 0, "received": 0})
        if is_lan_ip(src) and not is_lan_ip(dst):
            d["sent"] += b
        elif is_lan_ip(dst) and not is_lan_ip(src):
            d["received"] += b

    result = [{"hour": k, "sent": v["sent"], "received": v["received"]} for k, v in sorted(hourly.items())]
    return result


def trends_top_devices(days: int = 30, limit: int = 10) -> list[dict]:
    cutoff = int(time.time()) - (days * 86400)
    conn = get_conn()
    names = _hostnames(conn)
    rows = conn.execute(
        \"\"\"SELECT src_ip, dst_ip, SUM(bytes) AS bytes
           FROM flows WHERE last_seen >= ?
           GROUP BY src_ip, dst_ip\"\"\",
        (cutoff,)
    ).fetchall()
    conn.close()

    devices = {}
    for row in rows:
        src, dst, b = row["src_ip"], row["dst_ip"], row["bytes"]
        if is_lan_ip(src): devices[src] = devices.get(src, 0) + b
        if is_lan_ip(dst): devices[dst] = devices.get(dst, 0) + b

    result = [{"ip": ip, "hostname": names.get(ip, ip), "bytes": b} for ip, b in devices.items()]
    result.sort(key=lambda x: x["bytes"], reverse=True)
    return result[:limit]

"""

content += new_funcs

with open("db.py", "w") as f:
    f.write(content)
