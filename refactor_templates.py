import os, glob, re

for filepath in glob.glob('vm/webapp/templates/*.html'):
    with open(filepath, 'r') as f:
        html = f.read()
    
    # Add <option value="custom">
    if '<option value="custom">' not in html:
        html = html.replace('<option value="30d">Letzte 30 Tage</option>',
                            '<option value="30d">Letzte 30 Tage</option>\n      <option value="custom">Benutzerdefiniert</option>')
                            
    # Add inputs after select
    inputs_html = """
    <input type="datetime-local" id="custom-start" step="3600" class="hidden bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600" title="Start">
    <span id="custom-separator" class="hidden text-slate-400 text-sm">bis</span>
    <input type="datetime-local" id="custom-end" step="3600" class="hidden bg-slate-700 text-slate-100 rounded px-2 py-1 text-sm border border-slate-600" title="Ende">"""
    
    if 'id="custom-start"' not in html:
        html = html.replace('</select>', '</select>' + inputs_html)

    # Replace range=document... with range = getTimeParams()
    html = re.sub(r"const range\s*=\s*document\.getElementById\('range'\)\.value;", "const range = getTimeParams();", html)

    # In fetch URLs, change range=${range} to ${range}
    html = html.replace('range=${range}', '${range}')

    with open(filepath, 'w') as f:
        f.write(html)
