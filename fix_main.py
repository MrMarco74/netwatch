import re

with open('vm/webapp/main.py', 'r') as f:
    code = f.read()

replacements = [
    (r'db\.graph_data\(range, start, end\)', r'db.graph_data(range, start=start, end=end)'),
    (r'db\.internal_graph_data\(range, start, end\)', r'db.internal_graph_data(range, start=start, end=end)'),
    (r'db\.topology_data\(range, start, end\)', r'db.topology_data(range, start=start, end=end)'),
    (r'db\.top_flows\(range, start, end, min\(limit, 1000\), device\)', r'db.top_flows(range, min(limit, 1000), device, start=start, end=end)'),
    (r'db\.port_stats\(range, start, end\)', r'db.port_stats(range, start=start, end=end)'),
    (r'db\.protocol_breakdown\(range, start, end\)', r'db.protocol_breakdown(range, start=start, end=end)'),
    (r'db\.traffic_timeseries\(range, start, end, None if device == "all" else device\)', r'db.traffic_timeseries(range, None if device == "all" else device, start=start, end=end)'),
    (r'db\.internet_talkers\(range, start, end, device=device\)', r'db.internet_talkers(range, device=device, start=start, end=end)'),
    (r'db\.wan_traffic\(range, start, end\)', r'db.wan_traffic(range, start=start, end=end)'),
    (r'db\.external_targets\(range, start, end\)', r'db.external_targets(range, start=start, end=end)'),
    (r'db\.analysis_summary\(range, start, end\)', r'db.analysis_summary(range, start=start, end=end)'),
    (r'db\.internal_peers\(range, start, end, device\)', r'db.internal_peers(range, device, start=start, end=end)'),
    (r'db\.geo_traffic\(range, start, end\)', r'db.geo_traffic(range, start=start, end=end)'),
    (r'db\.country_stats\(code, range, start, end\)', r'db.country_stats(code, range, start=start, end=end)'),
    (r'db\.country_flows\(code, range, start, end\)', r'db.country_flows(code, range, start=start, end=end)')
]

for old, new in replacements:
    code = re.sub(old, new, code)

with open('vm/webapp/main.py', 'w') as f:
    f.write(code)
