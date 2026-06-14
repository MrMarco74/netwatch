import re
import glob

nav_html = """
    <nav class="flex items-center gap-2 ml-4 flex-wrap">
      <a href="/" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">🌐 Weltansicht</a>
      <a href="/internal" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">🏠 LAN-Graph</a>
      <a href="/topology" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">🔌 Topologie</a>
      <a href="/client" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">💻 Client-Drilldown</a>
      <a href="/trends" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">📈 Trends</a>
      <a href="/map" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">🗺️ Geo-Map</a>
      <a href="/targets" class="bg-emerald-800/80 hover:bg-emerald-700 border border-emerald-600 text-white text-sm px-3 py-1 rounded transition-colors">🎯 Ziele</a>
      <a href="/docs" class="bg-slate-800 hover:bg-slate-700 border border-slate-600 text-white text-sm px-3 py-1 rounded transition-colors">📖 Doku</a>
    </nav>
"""

# Regex to find old links and replace them or just inject nav
files = glob.glob("templates/*.html")

for file in files:
    if file in ["templates/client.html", "templates/trends.html", "templates/map.html"]:
        # We already put a nav here, but let's replace it with the updated one including docs
        with open(file, "r") as f: content = f.read()
        content = re.sub(r'<nav.*?</nav>', nav_html.strip(), content, flags=re.DOTALL)
        with open(file, "w") as f: f.write(content)
        continue

    with open(file, "r") as f: content = f.read()
    
    # Remove old links
    content = re.sub(r'<a href="[^"]+".*?</a>', '', content, flags=re.DOTALL)
    
    # Inject new nav after <h1...> or <span...> in header
    # Find the closing tag of the h1 or span in header to insert the nav
    if '<span class="text-xs text-slate-400 bg-slate-800' in content:
        content = re.sub(
            r'(<span class="text-xs text-slate-400 bg-slate-800[^>]*>.*?</span>)',
            r'\1\n' + nav_html,
            content,
            count=1,
            flags=re.DOTALL
        )
    else:
        content = re.sub(
            r'(<h1[^>]*>.*?</h1>)',
            r'\1\n' + nav_html,
            content,
            count=1,
            flags=re.DOTALL
        )

    # Clean up empty lines left from removed a tags
    content = re.sub(r'\n\s*\n\s*\n', '\n\n', content)

    with open(file, "w") as f: f.write(content)

