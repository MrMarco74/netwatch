#!/usr/bin/env python3
"""Download known malicious IPs and store them in the database.

Run daily via netwatch-threat-intel.timer.
"""
import ipaddress
import os
import sqlite3
import time
import urllib.request
from pathlib import Path

from categorization_schema import ensure_categorization_schema
import feed_status

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))

FEEDS = {
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "firehol_webclient": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_webclient.netset",
}

def download_and_parse(url: str) -> set[str]:
    print(f"Downloading {url}...")
    ips = set()
    req = urllib.request.Request(url, headers={'User-Agent': 'NetworkWatcher/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            content = response.read().decode('utf-8')
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                try:
                    # Some lists are CIDRs, some are individual IPs
                    net = ipaddress.ip_network(line)
                    if net.num_addresses == 1:
                        ips.add(str(net.network_address))
                    else:
                        # For simplicity, if it's a small subnet, expand it.
                        # For huge subnets, we skip to avoid blowing up the DB.
                        # In a real setup, we would use a specialized ipset or trie.
                        if net.prefixlen >= 24:
                            for ip in net:
                                ips.add(str(ip))
                except ValueError:
                    continue
    except Exception as e:
        print(f"Failed to fetch {url}: {e}")
    return ips

def main():
    if not DB_PATH.exists():
        print(f"Database {DB_PATH} not found.")
        return

    now = int(time.time())
    rows = []
    for source, url in FEEDS.items():
        ips = download_and_parse(url)
        print(f"Parsed {len(ips)} IPs from {source}")
        for ip in ips:
            rows.append((ip, source, now))

    if not rows:
        print("No IPs downloaded, aborting.")
        return

    conn = sqlite3.connect(DB_PATH)
    
    # Clear old entries to avoid eternal buildup if lists remove IPs
    conn.execute("DELETE FROM threat_ips")
    
    conn.executemany(
        "INSERT OR IGNORE INTO threat_ips (ip, source, added_at) VALUES (?, ?, ?)",
        rows
    )

    ensure_categorization_schema(conn)
    feed_status.record_feed_status(conn, "threat_intel", "FireHOL Threat-Feeds", len(rows), "ok", None, 86400)
    conn.commit()
    conn.close()
    
    print(f"Updated threat_ips table with {len(rows)} records.")

if __name__ == "__main__":
    main()
