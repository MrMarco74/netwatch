import os
import uuid
import time
import subprocess
import threading
from pathlib import Path
from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6

CAPTURE_DIR = Path("/opt/netwatch/captures")
CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

# jobs: job_id -> { "status", "started", "duration", "target", "is_country", "file", "process" }
jobs = {}

def cleanup_old_jobs():
    now = time.time()
    for job_id, job in list(jobs.items()):
        # Remove jobs older than 2 hours if they are done or error
        if job["status"] in ["done", "error"] and now - job["started"] > 7200:
            try:
                if job.get("file") and Path(job["file"]).exists():
                    Path(job["file"]).unlink()
            except:
                pass
            del jobs[job_id]

def capture_thread(job_id, target, is_country, duration):
    interface = os.environ.get("NETWATCH_INTERFACE", "enx6c1ff76157a7")
    final_pcap = CAPTURE_DIR / f"capture_{job_id}.pcap"
    jobs[job_id]["file"] = str(final_pcap)
    
    tcpdump_cmd = ["sudo", "/usr/bin/tcpdump", "-i", interface, "-w", "-"]
    if not is_country:
        tcpdump_cmd.extend(["host", target])
        
    if duration > 0:
        tcpdump_cmd = ["timeout", str(duration)] + tcpdump_cmd
        
    filter_cmd = [
        "/opt/netwatch/venv/bin/python", "/opt/netwatch/webapp/capture_filter.py",
        "1" if is_country else "0",
        target,
        str(final_pcap),
        "50" # Max 50MB
    ]
    
    try:
        p_tcpdump = subprocess.Popen(tcpdump_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p_filter = subprocess.Popen(filter_cmd, stdin=p_tcpdump.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p_tcpdump.stdout.close() # Allow p_tcpdump to receive SIGPIPE if p_filter exits
        
        jobs[job_id]["process"] = [p_tcpdump, p_filter]
        
        p_filter.wait()
        
        # Ensure tcpdump is also terminated if filter exits early (e.g. max size reached)
        try:
            p_tcpdump.terminate()
        except:
            pass
            
        if jobs[job_id]["status"] == "capturing":
            jobs[job_id]["status"] = "done"
    except Exception as e:
        jobs[job_id]["status"] = "error"
        jobs[job_id]["error"] = str(e)


def start_capture(target: str, is_country: bool, duration: int) -> str:
    cleanup_old_jobs()
    job_id = str(uuid.uuid4())
    
    jobs[job_id] = {
        "status": "capturing",
        "started": time.time(),
        "duration": duration,
        "target": target,
        "is_country": is_country,
        "file": None,
        "process": None
    }
    
    t = threading.Thread(target=capture_thread, args=(job_id, target, is_country, duration))
    t.daemon = True
    t.start()
    
    return job_id

def stop_capture(job_id: str):
    if job_id in jobs and jobs[job_id]["status"] == "capturing":
        procs = jobs[job_id].get("process")
        if procs:
            for p in procs:
                try:
                    p.terminate()
                except:
                    pass
        jobs[job_id]["status"] = "done"

def delete_capture(job_id: str):
    if job_id in jobs:
        try:
            stop_capture(job_id)
            if jobs[job_id].get("file") and Path(jobs[job_id]["file"]).exists():
                Path(jobs[job_id]["file"]).unlink()
        except:
            pass
        del jobs[job_id]

def get_status(job_id: str) -> dict:
    if job_id not in jobs:
        return {"status": "not_found"}
        
    job = jobs[job_id]
    elapsed = int(time.time() - job["started"])
    
    res = {"status": job["status"], "elapsed": elapsed, "duration": job["duration"]}
    if job.get("error"):
        res["error"] = job["error"]
        
    return res

def list_captures() -> list:
    res = []
    for jid, j in jobs.items():
        res.append({
            "job_id": jid,
            "status": j["status"],
            "target": j["target"],
            "duration": j["duration"],
            "elapsed": int(time.time() - j["started"])
        })
    return res

def get_preview(job_id: str, max_packets: int = 100) -> list[dict]:
    if job_id not in jobs or jobs[job_id]["status"] not in ["done", "capturing"]:
        return []
        
    file_path = jobs[job_id].get("file")
    if not file_path or not Path(file_path).exists():
        return []
        
    packets = []
    try:
        with PcapReader(file_path) as pcap_in:
            for i, pkt in enumerate(pcap_in):
                if i >= max_packets:
                    break
                    
                p = {"time": float(pkt.time), "src": "Unknown", "dst": "Unknown", "proto": "Unknown", "length": len(pkt)}
                
                if IP in pkt:
                    p["src"] = pkt[IP].src
                    p["dst"] = pkt[IP].dst
                    p["proto"] = "IP"
                    if TCP in pkt:
                        p["proto"] = f"TCP {pkt[TCP].sport}->{pkt[TCP].dport}"
                    elif UDP in pkt:
                        p["proto"] = f"UDP {pkt[UDP].sport}->{pkt[UDP].dport}"
                elif IPv6 in pkt:
                    p["src"] = pkt[IPv6].src
                    p["dst"] = pkt[IPv6].dst
                    p["proto"] = "IPv6"
                    if TCP in pkt:
                        p["proto"] = f"TCP {pkt[TCP].sport}->{pkt[TCP].dport}"
                    elif UDP in pkt:
                        p["proto"] = f"UDP {pkt[UDP].sport}->{pkt[UDP].dport}"
                        
                packets.append(p)
    except Exception:
        pass
        
    return packets

def get_file_path(job_id: str) -> str:
    if job_id in jobs and Path(jobs[job_id].get("file", "")).exists():
        return jobs[job_id].get("file")
    return None
