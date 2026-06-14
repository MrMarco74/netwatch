with open('vm/webapp/main.py', 'r') as f:
    content = f.read()

# Add FileResponse to imports
content = content.replace(
    'from fastapi.responses import HTMLResponse',
    'from fastapi.responses import HTMLResponse, FileResponse'
)

# Add import capture
if 'import capture' not in content:
    content = content.replace('import db\n', 'import db\nimport capture\n')

# Append endpoints
endpoints = """

@app.post("/api/capture/start")
def api_capture_start(target: str, is_country: bool = False, duration: int = 30):
    duration = min(max(duration, 5), 120) # restrict to 5s-120s
    job_id = capture.start_capture(target, is_country, duration)
    return {"job_id": job_id}

@app.get("/api/capture/status/{job_id}")
def api_capture_status(job_id: str):
    res = capture.get_status(job_id)
    if res.get("status") == "not_found":
        raise HTTPException(status_code=404, detail="Job not found")
    return res

@app.get("/api/capture/view/{job_id}")
def api_capture_view(job_id: str):
    res = capture.get_status(job_id)
    if res.get("status") != "done":
        raise HTTPException(status_code=400, detail="Capture not ready")
    packets = capture.get_preview(job_id, max_packets=200)
    return {"packets": packets}

@app.get("/api/capture/download/{job_id}")
def api_capture_download(job_id: str):
    file_path = capture.get_file_path(job_id)
    if not file_path:
        raise HTTPException(status_code=404, detail="File not found or not ready")
    return FileResponse(file_path, media_type="application/vnd.tcpdump.pcap", filename=f"capture_{job_id}.pcap")
"""

if 'api_capture_start' not in content:
    content += endpoints

with open('vm/webapp/main.py', 'w') as f:
    f.write(content)
