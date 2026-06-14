with open('vm/webapp/main.py', 'r') as f:
    content = f.read()

new_routes = """
@app.get("/alerts", response_class=HTMLResponse)
def page_alerts(request: Request):
    return templates.TemplateResponse(request, "alerts.html", {})

@app.get("/services", response_class=HTMLResponse)
def page_services(request: Request):
    return templates.TemplateResponse(request, "services.html", {})

@app.get("/api/alerts")
def api_alerts(limit: int = 100):
    conn = get_db_connection()
    rows = conn.execute("SELECT id, timestamp, severity, source, target, description, detail FROM security_alerts ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    
    alerts = []
    for r in rows:
        alerts.append({
            "id": r[0],
            "timestamp": r[1],
            "severity": r[2],
            "source": r[3],
            "target": r[4],
            "description": r[5],
            "detail": r[6]
        })
    return alerts

@app.get("/api/services")
def api_services():
    conn = get_db_connection()
    rows = conn.execute("SELECT ip, port, proto, first_seen, last_seen, confidence FROM discovered_services ORDER BY confidence DESC, last_seen DESC LIMIT 500").fetchall()
    conn.close()
    
    # Needs db.port_label for port name, we can import it or just use db module
    import db
    
    services = []
    for r in rows:
        services.append({
            "ip": r[0],
            "port": r[1],
            "proto": r[2],
            "first_seen": r[3],
            "last_seen": r[4],
            "confidence": r[5],
            "port_name": db.port_label(r[1])
        })
    return services
"""

if '@app.get("/alerts"' not in content:
    content += new_routes
    with open('vm/webapp/main.py', 'w') as f:
        f.write(content)

import glob
html_files = glob.glob('vm/webapp/templates/*.html')

new_nav_items = '      <a href="/alerts" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🚨 Alerts</a>\n      <a href="/services" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🔍 Services</a>'

for file in html_files:
    # Skip alerts and services html since we just created them with the proper nav
    if file.endswith('alerts.html') or file.endswith('services.html'): continue
    with open(file, 'r') as f:
        html = f.read()
    
    if 'href="/alerts"' not in html:
        # Insert before docs
        html = html.replace(
            '<a href="/docs"',
            new_nav_items + '\n      <a href="/docs"'
        )
        with open(file, 'w') as f:
            f.write(html)
