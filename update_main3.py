with open('vm/webapp/main.py', 'r') as f:
    content = f.read()

new_endpoint = """
@app.delete("/api/capture/{job_id}")
def api_capture_delete(job_id: str):
    capture.delete_capture(job_id)
    return {"status": "deleted"}
"""

if 'api_capture_delete' not in content:
    content += new_endpoint

with open('vm/webapp/main.py', 'w') as f:
    f.write(content)
