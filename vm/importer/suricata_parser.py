import json
import time
import os
import sqlite3
import subprocess
from pathlib import Path

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))
EVE_LOG = "/var/log/suricata/eve.json"

def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def parse_eve():
    if not os.path.exists(EVE_LOG):
        print(f"Warning: {EVE_LOG} not found. Suricata might not be running yet.")
        time.sleep(10)
    
    # We use tail -F to follow the file even if it rotates
    process = subprocess.Popen(['tail', '-F', EVE_LOG], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    
    for line in iter(process.stdout.readline, ''):
        if not line:
            continue
        try:
            event = json.loads(line)
            if event.get("event_type") == "alert":
                alert = event.get("alert", {})
                severity_map = {1: "high", 2: "medium", 3: "low"}
                severity = severity_map.get(alert.get("severity", 3), "info")
                
                src_ip = event.get("src_ip", "Unknown")
                dest_ip = event.get("dest_ip", "Unknown")
                desc = alert.get("signature", "Unknown Alert")
                category = alert.get("category", "")
                
                target = f"{dest_ip}:{event.get('dest_port', '')}" if event.get("dest_port") else dest_ip
                
                conn = get_db_connection()
                conn.execute(
                    "INSERT INTO security_alerts (timestamp, severity, source, target, description, detail) VALUES (?, ?, ?, ?, ?, ?)",
                    (int(time.time()), severity, src_ip, target, desc, category)
                )
                conn.commit()
                conn.close()
        except json.JSONDecodeError:
            pass
        except sqlite3.Error as e:
            print(f"DB Error: {e}")

if __name__ == "__main__":
    while True:
        try:
            parse_eve()
        except Exception as e:
            print(f"Parser crashed: {e}")
            time.sleep(5)
