import os
import glob

html_files = glob.glob('vm/webapp/templates/*.html')

new_nav_item = '<a href="/captures" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">💾 Captures</a>'

for file in html_files:
    if file.endswith('captures.html'): continue
    with open(file, 'r') as f:
        content = f.read()
    
    if 'href="/captures"' not in content:
        # Insert before Doku
        content = content.replace(
            '<a href="/docs"',
            new_nav_item + '\n      <a href="/docs"'
        )
        # Update current active class if needed (not strictly necessary but nice)
        with open(file, 'w') as f:
            f.write(content)

# Update main.py
with open('vm/webapp/main.py', 'r') as f:
    main_py = f.read()

if '@app.get("/captures", response_class=HTMLResponse)' not in main_py:
    new_route = """
@app.get("/captures", response_class=HTMLResponse)
def page_captures(request: Request):
    return templates.TemplateResponse("captures.html", {"request": request})
"""
    main_py += new_route
    with open('vm/webapp/main.py', 'w') as f:
        f.write(main_py)

# Create captures.html
captures_html = """<!DOCTYPE html>
<html lang="de" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watcher — PCAP Captures</title>
<script src="/static/vendor/tailwind.js"></script>
<script src="/static/common.js"></script>
</head>
<body class="bg-slate-950 bg-gradient-to-br from-slate-950 via-[#0f172a] to-slate-900 text-slate-200 h-screen flex flex-col font-sans overflow-hidden">

    <header class="flex flex-wrap items-center gap-4 px-4 py-3 border-b border-white/10 bg-slate-900/60 backdrop-blur-md shadow-lg z-10 sticky top-0">
    <div class="flex items-center gap-3">
      <h1 class="text-lg font-semibold text-white tracking-wide">Network Watcher</h1>
    </div>
    
    <nav class="flex items-center gap-1.5 flex-wrap">
      <a href="/" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🌐 Weltansicht</a>
      <a href="/internal" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🏠 LAN-Graph</a>
      <a href="/topology" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🔌 Topologie</a>
      <a href="/client" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">💻 Client</a>
      <a href="/trends" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">📈 Trends</a>
      <a href="/map" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🗺️ Map</a>
      <a href="/targets" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">🎯 Ziele</a>
      <a href="/captures" class="bg-cyan-700/80 border-cyan-600 text-white font-medium text-xs px-2.5 py-1 rounded border transition-colors">💾 Captures</a>
      <a href="/docs" class="bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white text-xs px-2.5 py-1 rounded border transition-colors">📖 Doku</a>
    </nav>
    </header>

    <main class="flex-1 p-6 overflow-y-auto">
        <div class="max-w-6xl mx-auto space-y-6">
            <div class="flex justify-between items-end">
                <div>
                    <h2 class="text-2xl font-bold text-white mb-2 flex items-center gap-2">
                        <span class="text-red-500 animate-pulse">🔴</span> Aktive & Historische PCAPs
                    </h2>
                    <p class="text-slate-400 text-sm">Hier werden alle laufenden Endlos-Mitschnitte und gespeicherten Netzwerk-Dumps verwaltet.</p>
                </div>
                <button onclick="loadCaptures()" class="bg-slate-800 hover:bg-slate-700 text-slate-300 px-4 py-2 rounded border border-slate-600 transition-colors">
                    🔄 Aktualisieren
                </button>
            </div>

            <div id="captures-grid" class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                <!-- Dynamically loaded -->
            </div>
            
            <div id="no-captures" class="hidden text-center py-20 bg-slate-900/50 rounded-xl border border-slate-800">
                <div class="text-4xl mb-4 opacity-50">📭</div>
                <h3 class="text-lg font-medium text-slate-300">Keine Captures vorhanden</h3>
                <p class="text-slate-500 text-sm mt-1">Starte einen neuen Capture über die Weltkarte, den LAN-Graphen oder die Client-Ansicht.</p>
            </div>
        </div>
    </main>

    <script src="/static/capture_modal.js"></script>
    <script>
        async function loadCaptures() {
            try {
                const res = await fetch('/api/capture/list');
                const data = await res.json();
                const grid = document.getElementById('captures-grid');
                const noCaps = document.getElementById('no-captures');
                
                if (!data.jobs || data.jobs.length === 0) {
                    grid.innerHTML = '';
                    noCaps.classList.remove('hidden');
                    return;
                }
                
                noCaps.classList.add('hidden');
                grid.innerHTML = data.jobs.map(j => {
                    const isRunning = j.status === 'capturing';
                    const isError = j.status === 'error';
                    const statusColor = isRunning ? 'text-green-400 bg-green-400/10 border-green-400/20' : 
                                      (isError ? 'text-red-400 bg-red-400/10 border-red-400/20' : 'text-slate-300 bg-slate-700 border-slate-600');
                                      
                    return `
                    <div class="bg-slate-900 border border-slate-700 rounded-xl p-5 shadow-lg flex flex-col relative overflow-hidden group">
                        ${isRunning ? '<div class="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-red-500 to-transparent"></div>' : ''}
                        
                        <div class="flex justify-between items-start mb-4">
                            <h3 class="text-lg font-bold text-slate-100 flex items-center gap-2">
                                ${isRunning ? '<span class="w-2 h-2 rounded-full bg-red-500 animate-pulse"></span>' : '📄'} 
                                ${j.target}
                            </h3>
                            <span class="text-xs px-2 py-0.5 rounded border ${statusColor}">
                                ${j.status.toUpperCase()}
                            </span>
                        </div>
                        
                        <div class="space-y-2 mb-6 flex-1 text-sm">
                            <div class="flex justify-between border-b border-slate-800 pb-1">
                                <span class="text-slate-500">Dauer</span>
                                <span class="font-mono text-cyan-400">${j.duration === 0 ? 'Endlos' : j.duration + 's'}</span>
                            </div>
                            <div class="flex justify-between border-b border-slate-800 pb-1">
                                <span class="text-slate-500">Laufzeit</span>
                                <span class="font-mono text-slate-300">${j.elapsed}s</span>
                            </div>
                            <div class="flex justify-between border-b border-slate-800 pb-1">
                                <span class="text-slate-500">Job-ID</span>
                                <span class="font-mono text-xs text-slate-600" title="${j.job_id}">${j.job_id.substr(0,8)}...</span>
                            </div>
                        </div>
                        
                        <div class="flex gap-2 mt-auto">
                            ${isRunning ? `
                                <button onclick="stopAndReload('${j.job_id}')" class="flex-1 bg-red-900/50 hover:bg-red-600 text-red-200 hover:text-white py-1.5 rounded text-sm border border-red-700 transition-colors">Stop</button>
                            ` : `
                                <a href="/api/capture/download/${j.job_id}" class="flex-1 text-center bg-cyan-900/50 hover:bg-cyan-600 text-cyan-200 hover:text-white py-1.5 rounded text-sm border border-cyan-700 transition-colors">Download</a>
                            `}
                            ${j.status !== 'capturing' ? `
                                <button onclick="deleteAndReload('${j.job_id}')" class="bg-slate-800 hover:bg-red-600 text-slate-300 hover:text-white px-3 py-1.5 rounded text-sm border border-slate-700 hover:border-red-700 transition-colors" title="Löschen">🗑️</button>
                            ` : ''}
                        </div>
                    </div>
                    `;
                }).join('');
            } catch (err) {
                console.error(err);
            }
        }

        async function stopAndReload(jobId) {
            await fetch(`/api/capture/stop/${jobId}`, { method: 'POST' });
            loadCaptures();
        }

        async function deleteAndReload(jobId) {
            if (confirm('Diesen Capture wirklich löschen?')) {
                await fetch(`/api/capture/${jobId}`, { method: 'DELETE' });
                loadCaptures();
            }
        }

        // Init
        loadCaptures();
        setInterval(loadCaptures, 3000); // Auto-refresh
    </script>
</body>
</html>"""

with open('vm/webapp/templates/captures.html', 'w') as f:
    f.write(captures_html)
