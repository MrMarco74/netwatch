import os
import sqlite3
import time
from pathlib import Path

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))

def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def analyze_port_scans(conn):
    # Detect IPs connecting to many distinct destination ports in the last 15 minutes
    now = int(time.time())
    start_time = now - 900
    
    rows = conn.execute("""
        SELECT src_ip, COUNT(DISTINCT dst_port) as port_count, dst_ip
        FROM flows 
        WHERE last_seen > ? AND proto = 'TCP'
        GROUP BY src_ip, dst_ip
        HAVING port_count > 50
    """, (start_time,)).fetchall()
    
    alerts = []
    for src_ip, count, dst_ip in rows:
        desc = "Potential Port Scan Detected"
        detail = f"Scanned {count} distinct ports on {dst_ip}"
        alerts.append((now, "medium", src_ip, dst_ip, desc, detail))
        
    if alerts:
        conn.executemany(
            "INSERT INTO security_alerts (timestamp, severity, source, target, description, detail) VALUES (?, ?, ?, ?, ?, ?)",
            alerts
        )

def analyze_data_exfiltration(conn):
    # Detect IPs transferring more than 500MB in the last 15 minutes
    now = int(time.time())
    start_time = now - 900
    
    rows = conn.execute("""
        SELECT src_ip, dst_ip, SUM(bytes) as total_bytes
        FROM flows 
        WHERE last_seen > ? 
        GROUP BY src_ip, dst_ip
        HAVING total_bytes > 500000000
    """, (start_time,)).fetchall()
    
    alerts = []
    for src_ip, dst_ip, total_bytes in rows:
        # Ignore traffic to LAN gateway or local IPs to reduce noise (ideally we use db.make_is_lan_func)
        if dst_ip.startswith("192.168.") or dst_ip.startswith("10.") or dst_ip.startswith("172."):
            continue
            
        desc = "Massive Data Transfer (Exfiltration?)"
        detail = f"Transferred {total_bytes / 1024 / 1024:.2f} MB to {dst_ip}"
        alerts.append((now, "high", src_ip, dst_ip, desc, detail))
        
    if alerts:
        conn.executemany(
            "INSERT INTO security_alerts (timestamp, severity, source, target, description, detail) VALUES (?, ?, ?, ?, ?, ?)",
            alerts
        )

def analyze_service_discovery(conn):
    # Find internal IPs receiving constant traffic on specific ports
    now = int(time.time())
    start_time = now - 3600 # look at last 1 hour
    
    rows = conn.execute("""
        SELECT dst_ip, dst_port, proto, MIN(first_seen), MAX(last_seen), COUNT(*) as connections
        FROM flows 
        WHERE last_seen > ?
          AND (dst_ip LIKE '192.168.%' OR dst_ip LIKE '10.%' OR dst_ip LIKE '172.%')
        GROUP BY dst_ip, dst_port, proto
        HAVING connections > 50
    """, (start_time,)).fetchall()
    
    upserts = []
    for ip, port, proto, fseen, lseen, conns in rows:
        upserts.append((ip, port, proto, fseen, lseen, 1))
        
    if upserts:
        conn.executemany("""
            INSERT INTO discovered_services (ip, port, proto, first_seen, last_seen, confidence)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip, port, proto) DO UPDATE SET 
                last_seen=excluded.last_seen,
                confidence=confidence + 1
        """, upserts)

def main():
    try:
        conn = get_db_connection()
        analyze_port_scans(conn)
        analyze_data_exfiltration(conn)
        analyze_service_discovery(conn)
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Analytics failed: {e}")

if __name__ == "__main__":
    main()
