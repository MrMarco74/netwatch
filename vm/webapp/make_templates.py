import os

header_html = """
  <header class="flex flex-wrap items-center gap-4 px-4 py-3 border-b border-white/10 bg-slate-900/60 backdrop-blur-md shadow-lg z-10">
    <h1 class="text-lg font-semibold text-white tracking-wide">Network Watcher</h1>
    <span class="text-xs text-slate-400 bg-slate-800 px-2 py-0.5 rounded border border-slate-700">v2.0 Enterprise</span>
    
    <nav class="flex items-center gap-2 ml-4">
      <a href="/" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">🌐 Weltansicht</a>
      <a href="/internal" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">🏠 LAN-Graph</a>
      <a href="/topology" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">🔌 Topologie</a>
      <a href="/client" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">💻 Client-Drilldown</a>
      <a href="/trends" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">📈 Trends</a>
      <a href="/map" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">🗺️ Geo-Map</a>
      <a href="/targets" class="bg-emerald-800/80 hover:bg-emerald-700 border border-emerald-600 text-white text-sm px-3 py-1 rounded transition-colors">🎯 Ziele</a>
    </nav>
"""

client_html = f"""<!DOCTYPE html>
<html lang="de" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watcher — Client Drilldown</title>
<script src="/static/vendor/tailwind.js"></script>
<script src="/static/vendor/chart.js"></script>
<script src="/static/common.js"></script>
</head>
<body class="bg-slate-950 bg-gradient-to-br from-slate-950 via-[#0f172a] to-slate-900 text-slate-200 h-screen flex flex-col font-sans overflow-hidden">

{header_html}
    <div class="ml-auto flex items-center gap-3">
      <select id="device-select" class="bg-indigo-900 text-indigo-100 font-bold rounded px-2 py-1 text-sm border border-indigo-700 shadow-inner">
        <option value="">Lade Geräte...</option>
      </select>
      <select id="range" class="bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600">
        <option value="5m">5 Min</option>
        <option value="1h" selected>1 Std</option>
        <option value="24h">24 Std</option>
        <option value="7d">7 Tage</option>
      </select>
      <button id="refresh" class="bg-cyan-700/80 hover:bg-cyan-600 border border-cyan-600/50 text-white text-sm px-3 py-1 rounded backdrop-blur-sm transition-colors">Aktualisieren</button>
    </div>
  </header>

  <main class="flex-1 overflow-y-auto p-4 space-y-4">
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      
      <!-- Timeseries -->
      <div class="lg:col-span-2 bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
        <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Verlauf</h3>
        <canvas id="timeseriesChart" height="200"></canvas>
      </div>
      
      <!-- Protocols -->
      <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
        <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Protokolle</h3>
        <canvas id="protoChart" height="200"></canvas>
      </div>

    </div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      
      <!-- Top External Targets -->
      <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
        <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Top Externe Ziele</h3>
        <table class="w-full text-sm">
          <tbody id="external-targets"></tbody>
        </table>
      </div>

      <!-- Top Internal Peers -->
      <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
        <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Top Interne Peers</h3>
        <table class="w-full text-sm">
          <tbody id="internal-peers"></tbody>
        </table>
      </div>

    </div>

    <!-- Flows -->
    <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
      <h3 class="text-xs font-bold text-slate-400 mb-2 uppercase tracking-wider">Letzte 100 Flows</h3>
      <table class="w-full text-xs text-left">
        <thead class="text-slate-400 uppercase border-b border-slate-700">
          <tr><th>Quelle</th><th>Ziel</th><th>Proto/App</th><th class="text-right">Volumen</th></tr>
        </thead>
        <tbody id="flows-body"></tbody>
      </table>
    </div>

  </main>

<script>
let timeseriesChart = new Chart(document.getElementById('timeseriesChart'), {{
  type: 'line', data: {{ labels: [], datasets: [] }},
  options: {{
    responsive: true, maintainAspectRatio: false,
    scales: {{
      x: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#334155' }} }},
      y: {{ ticks: {{ color: '#94a3b8', callback: v => humanBytes(v) }}, grid: {{ color: '#334155' }} }},
    }},
    plugins: {{ legend: {{ labels: {{ color: '#cbd5e1' }} }}, tooltip: {{ callbacks: {{ label: c => c.dataset.label + ': ' + humanBytes(c.raw) }} }} }}
  }}
}});

let protoChart = new Chart(document.getElementById('protoChart'), {{
  type: 'doughnut', data: {{ labels: [], datasets: [{{ data: [], backgroundColor: ['#0891b2', '#7c3aed', '#16a34a', '#d97706', '#dc2626', '#64748b'], borderColor: '#1e293b' }}] }},
  options: {{ responsive: true, maintainAspectRatio: false, plugins: {{ legend: {{ position: 'right', labels: {{ color: '#cbd5e1' }} }} }} }}
}});

async function loadDevices() {{
  const res = await fetch('/api/devices');
  const data = await res.json();
  const select = document.getElementById('device-select');
  select.innerHTML = '';
  data.devices.forEach(d => {{
    const opt = document.createElement('option');
    opt.value = d.ip; opt.textContent = d.hostname;
    select.appendChild(opt);
  }});
}}

async function loadData() {{
  const range = document.getElementById('range').value;
  const device = document.getElementById('device-select').value;
  if (!device) return;

  const [tsRes, protoRes, extRes, intRes, flowsRes] = await Promise.all([
    fetch(`/api/timeseries?range=${{range}}&device=${{device}}`),
    fetch(`/api/protocols?range=${{range}}&device=${{device}}`),
    fetch(`/api/internet-talkers?range=${{range}}&device=${{device}}`),
    fetch(`/api/internal-peers?range=${{range}}&device=${{device}}`),
    fetch(`/api/flows?range=${{range}}&device=${{device}}`)
  ]);
  
  const ts = await tsRes.json();
  const proto = await protoRes.json();
  const ext = await extRes.json();
  const intP = await intRes.json();
  const flows = await flowsRes.json();

  // Timeseries
  const buckets = [...new Set([...ts.sent, ...ts.received].map(p => p.bucket))].sort((a, b) => a - b);
  const sentMap = Object.fromEntries(ts.sent.map(p => [p.bucket, p.bytes]));
  const recvMap = Object.fromEntries(ts.received.map(p => [p.bucket, p.bytes]));
  timeseriesChart.data.labels = buckets.map(b => {{
    const d = new Date(b * 1000);
    return ts.bucket_seconds >= 86400 ? d.toLocaleDateString('de-DE') : d.toLocaleTimeString('de-DE', {{ hour: '2-digit', minute: '2-digit' }});
  }});
  timeseriesChart.data.datasets = [
    {{ label: 'Gesendet', data: buckets.map(b => sentMap[b] || 0), borderColor: '#0891b2', backgroundColor: '#0891b233', fill: true, tension: 0.2 }},
    {{ label: 'Empfangen', data: buckets.map(b => recvMap[b] || 0), borderColor: '#16a34a', backgroundColor: '#16a34a33', fill: true, tension: 0.2 }}
  ];
  timeseriesChart.update();

  // Protocols
  protoChart.data.labels = proto.protocols.map(p => p.proto.toUpperCase());
  protoChart.data.datasets[0].data = proto.protocols.map(p => p.bytes);
  protoChart.update();

  // Targets
  document.getElementById('external-targets').innerHTML = ext.talkers.map(t => `<tr class="border-b border-slate-800"><td class="py-1">${{t.top_peer}}</td><td class="py-1 text-right text-cyan-400">${{humanBytes(t.total)}}</td></tr>`).join('');
  document.getElementById('internal-peers').innerHTML = intP.peers.map(p => `<tr class="border-b border-slate-800"><td class="py-1">${{p.hostname}} <span class="text-xs text-slate-500">${{p.ip}}</span></td><td class="py-1 text-right text-emerald-400">${{humanBytes(p.bytes)}}</td></tr>`).join('');
  
  // Flows
  document.getElementById('flows-body').innerHTML = flows.flows.map(f => `<tr class="border-b border-slate-800/50 hover:bg-slate-800"><td class="py-1 px-1">${{f.src_host}}</td><td class="py-1 px-1">${{f.dst_host}}</td><td class="py-1 px-1">${{f.app || f.proto}}</td><td class="py-1 px-1 text-right">${{humanBytes(f.bytes)}}</td></tr>`).join('');
}}

document.getElementById('device-select').addEventListener('change', loadData);
document.getElementById('range').addEventListener('change', loadData);
document.getElementById('refresh').addEventListener('click', loadData);

loadDevices().then(loadData);
</script>
</body>
</html>
"""

trends_html = f"""<!DOCTYPE html>
<html lang="de" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watcher — Historische Trends</title>
<script src="/static/vendor/tailwind.js"></script>
<script src="/static/vendor/chart.js"></script>
<script src="/static/common.js"></script>
</head>
<body class="bg-slate-950 bg-gradient-to-br from-slate-950 via-[#0f172a] to-slate-900 text-slate-200 h-screen flex flex-col font-sans overflow-hidden">

{header_html}
    <div class="ml-auto flex items-center gap-3">
      <button id="refresh" class="bg-cyan-700/80 hover:bg-cyan-600 border border-cyan-600/50 text-white text-sm px-3 py-1 rounded backdrop-blur-sm transition-colors">Aktualisieren</button>
    </div>
  </header>

  <main class="flex-1 overflow-y-auto p-4 space-y-6">
    <!-- Daily Traffic -->
    <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
      <h3 class="text-sm font-bold text-slate-300 mb-2 uppercase tracking-wider">Tages-Volumen (Letzte 30 Tage)</h3>
      <div style="height: 250px"><canvas id="dailyChart"></canvas></div>
    </div>

    <!-- Hourly Traffic -->
    <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
      <h3 class="text-sm font-bold text-slate-300 mb-2 uppercase tracking-wider">Stunden-Profil (Letzte 7 Tage)</h3>
      <div style="height: 250px"><canvas id="hourlyChart"></canvas></div>
    </div>

    <!-- Top Devices 30 days -->
    <div class="bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-4">
      <h3 class="text-sm font-bold text-slate-300 mb-2 uppercase tracking-wider">Top LAN-Geräte (Letzte 30 Tage)</h3>
      <table class="w-full text-sm">
        <tbody id="top-devices"></tbody>
      </table>
    </div>

  </main>

<script>
let dailyChart = new Chart(document.getElementById('dailyChart'), {{
  type: 'bar', data: {{ labels: [], datasets: [] }},
  options: {{
    responsive: true, maintainAspectRatio: false, stacked: true,
    scales: {{
      x: {{ stacked: true, ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#334155' }} }},
      y: {{ stacked: true, ticks: {{ color: '#94a3b8', callback: v => humanBytes(v) }}, grid: {{ color: '#334155' }} }},
    }},
    plugins: {{ legend: {{ labels: {{ color: '#cbd5e1' }} }}, tooltip: {{ callbacks: {{ label: c => c.dataset.label + ': ' + humanBytes(c.raw) }} }} }}
  }}
}});

let hourlyChart = new Chart(document.getElementById('hourlyChart'), {{
  type: 'line', data: {{ labels: [], datasets: [] }},
  options: {{
    responsive: true, maintainAspectRatio: false,
    scales: {{
      x: {{ ticks: {{ color: '#94a3b8', maxTicksLimit: 24 }}, grid: {{ color: '#334155' }} }},
      y: {{ ticks: {{ color: '#94a3b8', callback: v => humanBytes(v) }}, grid: {{ color: '#334155' }} }},
    }},
    plugins: {{ legend: {{ labels: {{ color: '#cbd5e1' }} }}, tooltip: {{ callbacks: {{ label: c => c.dataset.label + ': ' + humanBytes(c.raw) }} }} }}
  }}
}});

async function loadData() {{
  const [dayRes, hourRes, devRes] = await Promise.all([
    fetch('/api/trends/daily'), fetch('/api/trends/hourly'), fetch('/api/trends/devices')
  ]);
  const daily = await dayRes.json();
  const hourly = await hourRes.json();
  const devices = await devRes.json();

  dailyChart.data.labels = daily.daily.map(d => d.day);
  dailyChart.data.datasets = [
    {{ label: 'Gesendet', data: daily.daily.map(d => d.sent), backgroundColor: '#0891b2' }},
    {{ label: 'Empfangen', data: daily.daily.map(d => d.received), backgroundColor: '#16a34a' }}
  ];
  dailyChart.update();

  hourlyChart.data.labels = hourly.hourly.map(d => d.hour);
  hourlyChart.data.datasets = [
    {{ label: 'Gesendet', data: hourly.hourly.map(d => d.sent), borderColor: '#0891b2', backgroundColor: '#0891b233', fill: true, tension: 0.2 }},
    {{ label: 'Empfangen', data: hourly.hourly.map(d => d.received), borderColor: '#16a34a', backgroundColor: '#16a34a33', fill: true, tension: 0.2 }}
  ];
  hourlyChart.update();

  document.getElementById('top-devices').innerHTML = devices.devices.map(d => `<tr class="border-b border-slate-800 hover:bg-slate-800/50"><td class="py-2 px-2 font-bold">${{d.hostname}} <span class="text-xs font-normal text-slate-500">${{d.ip}}</span></td><td class="py-2 px-2 text-right text-cyan-400 font-bold">${{humanBytes(d.bytes)}}</td></tr>`).join('');
}}

document.getElementById('refresh').addEventListener('click', loadData);
loadData();
</script>
</body>
</html>
"""

map_html = f"""<!DOCTYPE html>
<html lang="de" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watcher — Geo-Map</title>
<link rel="stylesheet" href="/static/vendor/jsvectormap.min.css" />
<script src="/static/vendor/tailwind.js"></script>
<script src="/static/vendor/jsvectormap.min.js"></script>
<script src="/static/vendor/world.js"></script>
<script src="/static/common.js"></script>
</head>
<body class="bg-slate-950 bg-gradient-to-br from-slate-950 via-[#0f172a] to-slate-900 text-slate-200 h-screen flex flex-col font-sans overflow-hidden">

{header_html}
    <div class="ml-auto flex items-center gap-3">
      <select id="range" class="bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600">
        <option value="1h">1 Std</option>
        <option value="24h" selected>24 Std</option>
        <option value="7d">7 Tage</option>
        <option value="30d">30 Tage</option>
      </select>
      <button id="refresh" class="bg-cyan-700/80 hover:bg-cyan-600 border border-cyan-600/50 text-white text-sm px-3 py-1 rounded backdrop-blur-sm transition-colors">Aktualisieren</button>
    </div>
  </header>

  <main class="flex-1 p-4 relative flex flex-col">
    <div class="flex-1 bg-slate-900/60 backdrop-blur-xl border border-white/10 rounded-xl shadow-xl p-2 relative">
      <div id="map" class="w-full h-full"></div>
    </div>
    <div id="legend" class="mt-4 flex gap-4 text-xs font-mono text-slate-400 justify-center"></div>
  </main>

<script>
let map;

async function loadData() {{
  const range = document.getElementById('range').value;
  const res = await fetch(`/api/geo-traffic?range=${{range}}`);
  const data = await res.json();
  
  if (map) map.destroy();
  
  // Prepare data for jsvectormap (ISO 3166-1 alpha-2)
  const seriesData = {{}};
  for (const [code, bytes] of Object.entries(data.countries)) {{
    seriesData[code.toUpperCase()] = bytes;
  }}

  map = new jsVectorMap({{
    selector: '#map',
    map: 'world',
    backgroundColor: 'transparent',
    regionStyle: {{
      initial: {{ fill: '#1e293b', stroke: '#334155', strokeWidth: 0.5 }},
      hover: {{ fill: '#0ea5e9' }}
    }},
    visualizeData: {{
      scale: ['#0f172a', '#0284c7', '#38bdf8'],
      values: seriesData
    }},
    onRegionTooltipShow(event, tooltip, code) {{
      const bytes = seriesData[code] || 0;
      tooltip.text(`
        <div style="text-align:center;">
          <b>${{tooltip.text()}}</b><br/>
          <span style="color:#38bdf8">${{humanBytes(bytes)}}</span>
        </div>
      `, true); // true for html
    }}
  }});
}}

document.getElementById('refresh').addEventListener('click', loadData);
document.getElementById('range').addEventListener('change', loadData);
loadData();
</script>
</body>
</html>
"""

os.makedirs("templates", exist_ok=True)
with open("templates/client.html", "w") as f: f.write(client_html)
with open("templates/trends.html", "w") as f: f.write(trends_html)
with open("templates/map.html", "w") as f: f.write(map_html)
