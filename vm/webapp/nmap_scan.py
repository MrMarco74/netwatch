import subprocess
import threading
import time
import uuid

# jobs: job_id -> { "status", "started", "target", "output", "success" }
jobs = {}

def cleanup_old_jobs():
    now = time.time()
    for job_id, job in list(jobs.items()):
        if job["status"] in ["done", "error"] and now - job["started"] > 7200:
            del jobs[job_id]

def scan_thread(job_id, target):
    cmd = ["nmap", "-F", "-sV", "-T4", target]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        jobs[job_id]["output"] = res.stdout
        jobs[job_id]["success"] = res.returncode == 0
        jobs[job_id]["status"] = "done"
    except Exception as e:
        jobs[job_id]["output"] = str(e)
        jobs[job_id]["success"] = False
        jobs[job_id]["status"] = "error"

def start_scan(target: str) -> str:
    cleanup_old_jobs()
    job_id = str(uuid.uuid4())

    jobs[job_id] = {
        "status": "scanning",
        "started": time.time(),
        "target": target,
        "output": None,
        "success": None,
    }

    t = threading.Thread(target=scan_thread, args=(job_id, target))
    t.daemon = True
    t.start()

    return job_id

def get_status(job_id: str) -> dict:
    if job_id not in jobs:
        return {"status": "not_found"}

    job = jobs[job_id]
    elapsed = int(time.time() - job["started"])
    return {
        "status": job["status"],
        "elapsed": elapsed,
        "output": job["output"],
        "success": job["success"],
    }
