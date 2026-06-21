import sys

db_code = """
def alerts_aggregated(hours: int, bucket_minutes: int) -> list[dict]:
    import time
    conn = get_conn()
    now = int(time.time())
    cutoff = now - (hours * 3600)
    cycle_secs = bucket_minutes * 60
    
    # Bucket calculation: cutoff + ((timestamp - cutoff) / cycle_secs) * cycle_secs
    # SQLite math: cutoff + ((timestamp - cutoff) / cycle_secs) * cycle_secs
    query = f\"\"\"
        SELECT 
            {cutoff} + ((timestamp - {cutoff}) / {cycle_secs}) * {cycle_secs} AS bucket_start,
            source,
            severity,
            COUNT(*) as count
        FROM security_alerts
        WHERE timestamp >= {cutoff}
        GROUP BY bucket_start, source, severity
    \"\"\"
    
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
"""

with open("vm/webapp/db.py", "a") as f:
    f.write("\n" + db_code)

main_code = """
@app.get("/api/alerts/aggregate")
def api_alerts_aggregate(hours: int = 24, bucket_minutes: int = 15):
    return db.alerts_aggregated(hours, bucket_minutes)
"""

with open("vm/webapp/main.py", "r") as f:
    content = f.read()

if "@app.get(\"/api/alerts/aggregate\")" not in content:
    content = content.replace("@app.get(\"/api/alerts\")", main_code + "\n@app.get(\"/api/alerts\")")
    with open("vm/webapp/main.py", "w") as f:
        f.write(content)
    print("Patched main.py")
else:
    print("main.py already patched")
