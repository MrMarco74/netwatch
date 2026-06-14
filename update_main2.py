with open('vm/webapp/main.py', 'r') as f:
    content = f.read()

# Update capture_start to allow duration 0
content = content.replace(
    'duration = min(max(duration, 5), 120) # restrict to 5s-120s',
    'if duration != 0: duration = min(max(duration, 5), 120)'
)

# Add new endpoints
new_endpoints = """
@app.get("/api/capture/list")
def api_capture_list():
    return {"jobs": capture.list_captures()}

@app.post("/api/capture/stop/{job_id}")
def api_capture_stop(job_id: str):
    capture.stop_capture(job_id)
    return {"status": "stopped"}
"""

if 'api_capture_list' not in content:
    content += new_endpoints

with open('vm/webapp/main.py', 'w') as f:
    f.write(content)
