import re

def insert_head(html):
    if 'capture_modal.js' not in html:
        return html.replace('</head>', '<script src="/static/capture_modal.js"></script>\n</head>')
    return html

def insert_button(html, target_js):
    if 'id="btn-pcap"' in html: return html
    btn = f'<button id="btn-pcap" onclick="{target_js}" class="bg-red-700/80 hover:bg-red-600 border border-red-600/50 text-white text-sm px-3 py-1 rounded backdrop-blur-sm transition-colors mr-2">🔴 PCAP</button>'
    return html.replace('<button id="refresh"', btn + '\n      <button id="refresh"')


# 1. client.html
with open('vm/webapp/templates/client.html', 'r') as f: html = f.read()
html = insert_head(html)
# target is the selected device
js = "const d = document.getElementById('device-select').value; if(d) openCaptureModal(d, false); else alert('Bitte zuerst ein Gerät auswählen!');"
html = insert_button(html, js)
with open('vm/webapp/templates/client.html', 'w') as f: f.write(html)


# 2. country.html
with open('vm/webapp/templates/country.html', 'r') as f: html = f.read()
html = insert_head(html)
js = "openCaptureModal(code, true);"
html = insert_button(html, js)
with open('vm/webapp/templates/country.html', 'w') as f: f.write(html)


# 3. map.html
with open('vm/webapp/templates/map.html', 'r') as f: html = f.read()
html = insert_head(html)
js = "const t = prompt('Gib einen Ländercode (z.B. US, DE) oder eine Client-IP ein:'); if(t){ const isC = t.length <= 3; openCaptureModal(t, isC); }"
html = insert_button(html, js)
with open('vm/webapp/templates/map.html', 'w') as f: f.write(html)
