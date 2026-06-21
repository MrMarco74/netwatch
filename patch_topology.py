import re

with open("vm/webapp/db.py", "r") as f:
    content = f.read()

def replace_func(func_name, replacement):
    global content
    match = re.search(r'^def ' + func_name + r'\(.*?\) -> .*?:', content, re.MULTILINE | re.DOTALL)
    if not match:
        print(f"Could not find {func_name}")
        return
    start_idx = match.start()
    
    # Find next function to determine end
    next_match = re.search(r'^def ', content[start_idx+1:], re.MULTILINE)
    if next_match:
        end_idx = start_idx + 1 + next_match.start()
    else:
        end_idx = len(content)
        
    content = content[:start_idx] + replacement + "\n\n" + content[end_idx:]

internal_graph_replacement = '''def internal_graph_data(range_key: str, start: int | None = None, end: int | None = None) -> dict:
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

    return {"nodes": nodes, "edges": edges}'''

topology_replacement = '''def topology_data(range_key: str, start: int | None = None, end: int | None = None) -> dict:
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

    return {"nodes": nodes, "edges": edges}'''

replace_func("internal_graph_data", internal_graph_replacement)
replace_func("topology_data", topology_replacement)

with open("vm/webapp/db.py", "w") as f:
    f.write(content)
