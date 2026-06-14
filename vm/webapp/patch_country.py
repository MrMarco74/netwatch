import os
import re

# 1. Update db.py
db_new_funcs = """

def country_stats(code: str, range_key: str) -> dict:
    cutoff = int(time.time()) - range_seconds(range_key)
    conn = get_conn()
    is_lan = make_is_lan_func(conn)
    names = _hostnames(conn)
    meta = _ip_metadata(conn)

    rows = conn.execute(
        \"\"\"SELECT f.src_ip, f.dst_ip, f.proto, SUM(f.bytes) AS bytes
           FROM flows f
           LEFT JOIN ip_metadata m1 ON f.src_ip = m1.ip
           LEFT JOIN ip_metadata m2 ON f.dst_ip = m2.ip
           WHERE f.last_seen >= ? AND (m1.country = ? OR m2.country = ?)
           GROUP BY f.src_ip, f.dst_ip, f.proto\"\"\",
        (cutoff, code, code)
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


def country_flows(code: str, range_key: str, limit: int = 100) -> dict:
    cutoff = int(time.time()) - range_seconds(range_key)
    conn = get_conn()
    names = _hostnames(conn)
    meta = _ip_metadata(conn)

    rows = conn.execute(
        \"\"\"SELECT f.*
           FROM flows f
           LEFT JOIN ip_metadata m1 ON f.src_ip = m1.ip
           LEFT JOIN ip_metadata m2 ON f.dst_ip = m2.ip
           WHERE f.last_seen >= ? AND (m1.country = ? OR m2.country = ?)
           ORDER BY f.last_seen DESC LIMIT ?\"\"\",
        (cutoff, code, code, limit)
    ).fetchall()
    conn.close()

    result = []
    for row in rows:
        result.append({
            "last_seen": row["last_seen"],
            "src_ip": row["src_ip"],
            "src_host": meta.get(row["src_ip"], {}).get("domain") or names.get(row["src_ip"], row["src_ip"]),
            "src_port": row["src_port"],
            "dst_ip": row["dst_ip"],
            "dst_host": meta.get(row["dst_ip"], {}).get("domain") or names.get(row["dst_ip"], row["dst_ip"]),
            "dst_port": row["dst_port"],
            "proto": row["proto"],
            "bytes": row["bytes"],
            "app": port_label(row["dst_port"]) or port_label(row["src_port"]) or row["proto"].upper(),
        })
    return {"flows": result}

"""

with open("db.py", "r") as f: content = f.read()
if "def country_stats(" not in content:
    with open("db.py", "a") as f: f.write(db_new_funcs)

# 2. Update main.py
main_new_funcs = """
@app.get("/country", response_class=HTMLResponse)
def country_view(request: Request):
    return templates.TemplateResponse(request, "country.html", {})

@app.get("/api/country-stats")
def api_country_stats(code: str, range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d)$")):
    return db.country_stats(code, range)

@app.get("/api/country-flows")
def api_country_flows(code: str, range: str = Query("1h", pattern="^(5m|1h|24h|7d|30d)$")):
    return db.country_flows(code, range)
"""
with open("main.py", "r") as f: content = f.read()
if "def country_view" not in content:
    with open("main.py", "a") as f: f.write(main_new_funcs)

# 3. Update map.html to add click handler
with open("templates/map.html", "r") as f: content = f.read()
if "onRegionClick(event, code) {" not in content:
    content = content.replace("onRegionTooltipShow(event, tooltip, code) {", "onRegionClick(event, code) {\n      window.location.href = `/country?code=${code.toUpperCase()}`;\n    },\n    onRegionTooltipShow(event, tooltip, code) {")
    with open("templates/map.html", "w") as f: f.write(content)

# 4. Create country.html (reuse client.html structure)
# Get the header from client.html to ensure it's harmonized
with open("templates/client.html", "r") as f: client_content = f.read()
header_match = re.search(r'<header.*?</header>', client_content, re.DOTALL)
header_html = header_match.group(0) if header_match else ""

# Replace the active class logic in header
header_html = re.sub(r'class="bg-cyan-700/80[^"]*"', 'class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors"', header_html)
header_html = header_html.replace('href="/map" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white', 'href="/map" class="bg-cyan-700/80 border-cyan-600 text-white font-medium')
# Keep it highlighted on Map but we are in country details

# Replace controls
controls = """
    <div class="ml-auto flex items-center gap-3 flex-wrap">
      <span id="country-title" class="text-cyan-400 font-bold px-2">Land wird geladen...</span>
      <select id="range" class="bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600">
        <option value="5m">5 Min</option>
        <option value="1h">1 Std</option>
        <option value="24h" selected>24 Std</option>
        <option value="7d">7 Tage</option>
        <option value="30d">30 Tage</option>
      </select>
      <button id="refresh" class="bg-cyan-700/80 hover:bg-cyan-600 border border-cyan-600/50 text-white text-sm px-3 py-1 rounded backdrop-blur-sm transition-colors">Aktualisieren</button>
    </div>
  </header>
"""
header_html = re.sub(r'<div class="ml-auto.*?</header>', controls, header_html, flags=re.DOTALL)

country_html = f"""<!DOCTYPE html>
<html lang="de" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watcher — L\u00e4nder Drilldown</title>
<script src="/static/vendor/tailwind.js"></script>
<script src="/static/vendor/chart.js"></script>
<script src="/static/common.js"></script>
</head>
<body class="bg-slate-950 bg-gradient-to-br from-slate-950 via-[#0f172a] to-slate-900 text-slate-200 h-screen flex flex-col font-sans overflow-hidden">

{header_html}

  <main class="flex-1 overflow-y-auto p-4 space-y-4">
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      
      <!-- Top LAN Devices -->
      <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
        <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Top LAN-Ger\u00e4te</h3>
        <table class="w-full text-sm">
          <tbody id="lan-devices"></tbody>
        </table>
      </div>

      <!-- Top Targets -->
      <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
        <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Top Ziele im Land</h3>
        <table class="w-full text-sm">
          <tbody id="country-targets"></tbody>
        </table>
      </div>
      
      <!-- Protocols -->
      <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
        <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Protokolle</h3>
        <div style="position: relative; height: 180px; width: 100%;">
          <canvas id="protoChart"></canvas>
        </div>
      </div>

    </div>

    <!-- Flows -->
    <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
      <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Letzte 100 Flows</h3>
      <table class="w-full text-xs text-left">
        <thead class="text-slate-400 uppercase border-b border-slate-700">
          <tr><th>Wann</th><th>Wer (LAN)</th><th>Wohin (Land)</th><th>Proto/App</th><th class="text-right">Wieviel</th></tr>
        </thead>
        <tbody id="flows-body"></tbody>
      </table>
    </div>

  </main>

<script>
const urlParams = new URLSearchParams(window.location.search);
const code = urlParams.get('code');
if (!code) window.location.href = '/map';
document.getElementById('country-title').textContent = "Land: " + code.toUpperCase();

let protoChart = new Chart(document.getElementById('protoChart'), {{
  type: 'doughnut', data: {{ labels: [], datasets: [{{ data: [], backgroundColor: ['#0891b2', '#7c3aed', '#16a34a', '#d97706', '#dc2626', '#64748b'], borderColor: '#1e293b' }}] }},
  options: {{ responsive: true, maintainAspectRatio: false, plugins: {{ legend: {{ position: 'right', labels: {{ color: '#cbd5e1' }} }} }} }}
}});

async function loadData() {{
  const range = document.getElementById('range').value;
  const [statsRes, flowsRes] = await Promise.all([
    fetch(`/api/country-stats?code=${{code}}&range=${{range}}`),
    fetch(`/api/country-flows?code=${{code}}&range=${{range}}`)
  ]);
  
  const stats = await statsRes.json();
  const flows = await flowsRes.json();

  // Protocols
  protoChart.data.labels = stats.protocols.map(p => p.proto.toUpperCase());
  protoChart.data.datasets[0].data = stats.protocols.map(p => p.bytes);
  protoChart.update();

  // Tables
  document.getElementById('lan-devices').innerHTML = stats.lan_devices.map(d => `<tr class="border-b border-slate-800"><td class="py-1">${{d.hostname}}</td><td class="py-1 text-right text-emerald-400 font-bold">${{humanBytes(d.bytes)}}</td></tr>`).join('');
  document.getElementById('country-targets').innerHTML = stats.targets.map(t => `<tr class="border-b border-slate-800"><td class="py-1 overflow-hidden text-ellipsis whitespace-nowrap max-w-[150px]" title="${{t.host}}">${{t.host}}</td><td class="py-1 text-right text-cyan-400 font-bold">${{humanBytes(t.bytes)}}</td></tr>`).join('');
  
  // Flows
  document.getElementById('flows-body').innerHTML = flows.flows.map(f => {{
    const timeStr = new Date(f.last_seen * 1000).toLocaleTimeString('de-DE');
    return `<tr class="border-b border-slate-800/50 hover:bg-slate-800">
      <td class="py-1.5 px-1 text-slate-400">${{timeStr}}</td>
      <td class="py-1.5 px-1 text-emerald-300 font-medium">${{f.src_host}}</td>
      <td class="py-1.5 px-1 text-cyan-300 font-medium">${{f.dst_host}}</td>
      <td class="py-1.5 px-1"><span class="bg-slate-800 px-1.5 py-0.5 rounded border border-slate-700">${{f.app || f.proto}}</span></td>
      <td class="py-1.5 px-1 text-right font-mono">${{humanBytes(f.bytes)}}</td>
    </tr>`;
  }}).join('');
}}

document.getElementById('range').addEventListener('change', loadData);
document.getElementById('refresh').addEventListener('click', loadData);

loadData();
</script>
</body>
</html>
"""

with open("templates/country.html", "w") as f: f.write(country_html)
