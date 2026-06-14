import re
import glob
import os

templates = glob.glob("templates/*.html")

nav_items = {
    "/": ("🌐 Weltansicht", "index.html"),
    "/internal": ("🏠 LAN-Graph", "internal.html"),
    "/topology": ("🔌 Topologie", "topology.html"),
    "/client": ("💻 Client", "client.html"),
    "/trends": ("📈 Trends", "trends.html"),
    "/map": ("🗺️ Map", "map.html"),
    "/targets": ("🎯 Ziele", "targets.html"),
    "/docs": ("📖 Doku", "docs.html"),
}

for filepath in templates:
    filename = os.path.basename(filepath)
    with open(filepath, "r") as f:
        content = f.read()

    # Extract the header block
    header_match = re.search(r'<header[^>]*>(.*?)</header>', content, re.DOTALL)
    if not header_match:
        continue
    
    header_inner = header_match.group(1)

    # Extract controls (everything after </nav>)
    controls_html = ""
    nav_split = header_inner.split('</nav>')
    if len(nav_split) > 1:
        controls_html = nav_split[1].strip()
        # If controls are already wrapped in <div class="ml-auto...">, unwrap them to avoid nesting
        if controls_html.startswith('<div class="ml-auto'):
            # Simple unwrap: remove the first <div ...> and the last </div>
            controls_html = re.sub(r'^<div[^>]*>', '', controls_html).strip()
            if controls_html.endswith('</div>'):
                controls_html = controls_html[:-6].strip()

    # Build the new nav
    nav_links = ""
    for path, (label, target_file) in nav_items.items():
        if target_file == filename:
            css = "bg-cyan-700/80 border-cyan-600 text-white font-medium"
        else:
            css = "bg-slate-800/80 hover:bg-slate-700 border-slate-700 text-slate-300 hover:text-white"
        
        nav_links += f'      <a href="{path}" class="{css} text-xs px-2.5 py-1 rounded border transition-colors">{label}</a>\n'

    new_header = f"""  <header class="flex flex-wrap items-center gap-4 px-4 py-3 border-b border-white/10 bg-slate-900/60 backdrop-blur-md shadow-lg z-10 sticky top-0">
    <div class="flex items-center gap-3">
      <h1 class="text-lg font-semibold text-white tracking-wide">Network Watcher</h1>
      <span class="text-[10px] text-cyan-400 font-mono bg-cyan-950/50 px-1.5 py-0.5 rounded border border-cyan-800/50">v2.0</span>
    </div>
    
    <nav class="flex items-center gap-1.5 flex-wrap">
{nav_links.rstrip()}
    </nav>

    <div class="ml-auto flex items-center gap-3 flex-wrap">
      {controls_html}
    </div>
  </header>"""

    content = content[:header_match.start()] + new_header + content[header_match.end():]
    
    with open(filepath, "w") as f:
        f.write(content)
