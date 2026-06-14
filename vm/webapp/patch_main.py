import re

with open("main.py", "r") as f:
    content = f.read()

# 1. Add new HTML routes
html_routes = """
@app.get("/client", response_class=HTMLResponse)
def client_view(request: Request):
    return templates.TemplateResponse(request, "client.html", {})

@app.get("/trends", response_class=HTMLResponse)
def trends_view(request: Request):
    return templates.TemplateResponse(request, "trends.html", {})

@app.get("/map", response_class=HTMLResponse)
def map_view(request: Request):
    return templates.TemplateResponse(request, "map.html", {})
"""
content = re.sub(
    r"@app.get\(\"/targets\", response_class=HTMLResponse\)\ndef targets_view\(request: Request\):\n    return templates.TemplateResponse\(request, \"targets.html\", \{\}\)",
    "@app.get(\"/targets\", response_class=HTMLResponse)\ndef targets_view(request: Request):\n    return templates.TemplateResponse(request, \"targets.html\", {})\n" + html_routes,
    content
)

# 2. Update existing APIs with optional device parameter
content = re.sub(
    r"def api_flows\(range: str = Query\(\"1h\", pattern=\"\^\(5m\|1h\|24h\|7d\|30d\)\$\"\)\):",
    "def api_flows(range: str = Query(\"1h\", pattern=\"^(5m|1h|24h|7d|30d)$\"), device: str = None):",
    content
)
content = re.sub(
    r"return \{\"flows\": db.flows_data\(range\)\}",
    "return {\"flows\": db.flows_data(range, device=device)}",
    content
)

content = re.sub(
    r"def api_protocols\(range: str = Query\(\"1h\", pattern=\"\^\(5m\|1h\|24h\|7d\|30d\)\$\"\)\):",
    "def api_protocols(range: str = Query(\"1h\", pattern=\"^(5m|1h|24h|7d|30d)$\"), device: str = None):",
    content
)
content = re.sub(
    r"return \{\"protocols\": db.protocol_stats\(range\)\}",
    "return {\"protocols\": db.protocol_stats(range, device=device)}",
    content
)

content = re.sub(
    r"def api_internet_talkers\(range: str = Query\(\"1h\", pattern=\"\^\(5m\|1h\|24h\|7d\|30d\)\$\"\)\):",
    "def api_internet_talkers(range: str = Query(\"1h\", pattern=\"^(5m|1h|24h|7d|30d)$\"), device: str = None):",
    content
)
content = re.sub(
    r"return \{\"talkers\": db.internet_talkers\(range\)\}",
    "return {\"talkers\": db.internet_talkers(range, device=device)}",
    content
)


# 3. Add new APIs
new_apis = """
@app.get("/api/internal-peers")
def api_internal_peers(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d)$"), device: str = None):
    if not device: return {"peers": []}
    return {"peers": db.internal_peers(range, device)}

@app.get("/api/geo-traffic")
def api_geo_traffic(range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d)$")):
    return {"countries": db.geo_traffic(range)}

@app.get("/api/trends/daily")
def api_trends_daily():
    return {"daily": db.trends_daily(30)}

@app.get("/api/trends/hourly")
def api_trends_hourly():
    return {"hourly": db.trends_hourly(7)}

@app.get("/api/trends/devices")
def api_trends_devices():
    return {"devices": db.trends_top_devices(30)}
"""

content += new_apis

with open("main.py", "w") as f:
    f.write(content)
