import re

with open("db.py", "r") as f:
    content = f.read()

# 1. Inject make_is_lan_func after _local_ipv6_prefixes
make_func = """
def make_is_lan_func(conn):
    all_ips = _all_seen_ips(conn)
    local_v6_prefixes = _local_ipv6_prefixes(all_ips)
    def is_lan(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.version == 4:
            return _is_device_ip(ip) or str(addr) == GATEWAY_IP
        return (int(addr) >> 64) in local_v6_prefixes or addr.is_private or addr.is_link_local or addr.is_multicast
    return is_lan
"""
content = re.sub(
    r'def internet_talkers',
    make_func + '\n\ndef internet_talkers',
    content
)

# 2. Patch functions to instantiate and use is_lan
funcs_to_patch = [
    "flows_data",
    "internal_graph_data",
    "external_targets",
    "internal_peers",
    "geo_traffic",
    "trends_daily",
    "trends_hourly",
    "trends_top_devices"
]

for func in funcs_to_patch:
    # Find the def func(...) line
    pattern = r'(def ' + func + r'\(.*?\).*?:.*?conn = get_conn\(\))'
    # Insert is_lan = make_is_lan_func(conn) after get_conn()
    content = re.sub(
        pattern,
        r'\1\n    is_lan = make_is_lan_func(conn)',
        content,
        flags=re.DOTALL | re.MULTILINE
    )

# 3. Replace is_lan_ip with is_lan in those specific areas.
# Just do a blanket replace of is_lan_ip with is_lan, except for the definition of is_lan_ip itself.
# We will leave the original is_lan_ip definition untouched for anything that doesn't have a conn.
content = re.sub(r'(?<!def )is_lan_ip\(', 'is_lan(', content)

with open("db.py", "w") as f:
    f.write(content)
