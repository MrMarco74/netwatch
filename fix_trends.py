import re

# 1. Fix main.py
with open('vm/webapp/main.py', 'r') as f:
    main_code = f.read()

main_code = re.sub(
    r'@app\.get\("/api/trends/daily"\)\ndef api_trends_daily\(\):\n    return \{"daily": db\.trends_daily\(30\)\}',
    r'@app.get("/api/trends/daily")\ndef api_trends_daily(range: str = Query("30d", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):\n    return {"daily": db.trends_daily(range, start=start, end=end)}',
    main_code
)
main_code = re.sub(
    r'@app\.get\("/api/trends/hourly"\)\ndef api_trends_hourly\(\):\n    return \{"hourly": db\.trends_hourly\(7\)\}',
    r'@app.get("/api/trends/hourly")\ndef api_trends_hourly(range: str = Query("7d", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):\n    return {"hourly": db.trends_hourly(range, start=start, end=end)}',
    main_code
)
main_code = re.sub(
    r'@app\.get\("/api/trends/devices"\)\ndef api_trends_devices\(\):\n    return \{"devices": db\.trends_top_devices\(30\)\}',
    r'@app.get("/api/trends/devices")\ndef api_trends_devices(range: str = Query("30d", pattern="^(5m|1h|24h|7d|30d|custom)$"), start: int = None, end: int = None):\n    return {"devices": db.trends_top_devices(range, start=start, end=end)}',
    main_code
)

with open('vm/webapp/main.py', 'w') as f:
    f.write(main_code)


# 2. Fix db.py
with open('vm/webapp/db.py', 'r') as f:
    db_code = f.read()

db_code = re.sub(
    r'def trends_daily\(days: int = 30\) -> list\[dict\]:\n    cutoff = int\(time\.time\(\)\) - \(days \* 86400\)',
    r'def trends_daily(range_key: str = "30d", start: int | None = None, end: int | None = None) -> list[dict]:\n    start_ts, end_ts = get_time_bounds(range_key, start, end)',
    db_code
)
db_code = re.sub(
    r'def trends_hourly\(days: int = 7\) -> list\[dict\]:\n    cutoff = int\(time\.time\(\)\) - \(days \* 86400\)',
    r'def trends_hourly(range_key: str = "7d", start: int | None = None, end: int | None = None) -> list[dict]:\n    start_ts, end_ts = get_time_bounds(range_key, start, end)',
    db_code
)
db_code = re.sub(
    r'def trends_top_devices\(days: int = 30, limit: int = 10\) -> list\[dict\]:\n    cutoff = int\(time\.time\(\)\) - \(days \* 86400\)',
    r'def trends_top_devices(range_key: str = "30d", limit: int = 10, start: int | None = None, end: int | None = None) -> list[dict]:\n    start_ts, end_ts = get_time_bounds(range_key, start, end)',
    db_code
)
# And fix trends_top_devices signature everywhere
# actually wait, let's make sure limits work:
db_code = re.sub(
    r'def trends_top_devices\(range_key: str = "30d", limit: int = 10, start: int \| None = None, end: int \| None = None\) -> list\[dict\]:\n    start_ts, end_ts = get_time_bounds\(range_key, start, end\)',
    r'def trends_top_devices(range_key: str = "30d", limit: int = 10, start: int | None = None, end: int | None = None) -> list[dict]:\n    start_ts, end_ts = get_time_bounds(range_key, start, end)',
    db_code
) # Just identity replace if it worked


with open('vm/webapp/db.py', 'w') as f:
    f.write(db_code)


# 3. Fix trends.html
with open('vm/webapp/templates/trends.html', 'r') as f:
    html = f.read()

header_append = """
    <select id="range" class="bg-slate-800 text-slate-200 rounded px-2 py-1 text-sm border border-slate-700 outline-none focus:border-cyan-500">
      <option value="5m">Letzte 5 Min</option>
      <option value="1h">Letzte 1 Std</option>
      <option value="24h">Letzte 24 Std</option>
      <option value="7d" selected>Letzte 7 Tage</option>
      <option value="30d">Letzte 30 Tage</option>
      <option value="custom">Benutzerdefiniert</option>
    </select>
    <input type="datetime-local" id="custom-start" step="3600" class="hidden bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600" title="Start">
    <span id="custom-separator" class="hidden text-slate-400 text-sm">-</span>
    <input type="datetime-local" id="custom-end" step="3600" class="hidden bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600" title="Ende">
"""

html = re.sub(r'(<div class="ml-auto flex items-center gap-3 flex-wrap">)', r'\1' + header_append, html)

# modify loadData
html = re.sub(
    r"fetch\('/api/trends/daily'\), fetch\('/api/trends/hourly'\), fetch\('/api/trends/devices'\)",
    r"fetch('/api/trends/daily?'+getTimeParams()), fetch('/api/trends/hourly?'+getTimeParams()), fetch('/api/trends/devices?'+getTimeParams())",
    html
)

with open('vm/webapp/templates/trends.html', 'w') as f:
    f.write(html)
