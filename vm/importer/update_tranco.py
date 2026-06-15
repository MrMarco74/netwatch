#!/usr/bin/env python3
"""Tranco Top Domains Updater.

Downloads the latest Tranco Top 1 Million list, extracts the top 10,000 domains,
and saves them to the database. It also retroactively updates `ip_metadata` 
to mark existing IPs as 'known_good' if their domain matches.
"""
import io
import os
import sqlite3
import urllib.request
import zipfile

from categorization_schema import ensure_categorization_schema
import feed_status

DB_PATH = os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db")
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
TOP_N = 10000

def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def download_tranco():
    print(f"Downloading Tranco list from {TRANCO_URL}...")
    req = urllib.request.Request(TRANCO_URL, headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req) as resp:
        with zipfile.ZipFile(io.BytesIO(resp.read())) as z:
            csv_name = z.namelist()[0]
            with z.open(csv_name) as f:
                content = f.read().decode('utf-8')
    
    domains = []
    for line in content.strip().split('\n')[:TOP_N]:
        if ',' in line:
            rank, domain = line.split(',', 1)
            domains.append(domain.strip())
    
    return domains

def update_db(domains):
    if not domains:
        print("No domains downloaded.")
        return

    print(f"Updating database with {len(domains)} Tranco domains...")
    conn = get_db_connection()
    
    # Update tranco_domains table
    conn.execute("CREATE TABLE IF NOT EXISTS tranco_domains (domain TEXT PRIMARY KEY)")
    conn.execute("DELETE FROM tranco_domains")
    conn.executemany("INSERT INTO tranco_domains (domain) VALUES (?)", [(d,) for d in domains])
    
    # Retroactively update ip_metadata
    # We load all domains that are not known_good and check if they match
    rows = conn.execute("SELECT ip, domain FROM ip_metadata WHERE is_known_good = 0 AND domain IS NOT NULL").fetchall()
    
    tranco_set = set(domains)
    to_update = []
    
    for ip, domain in rows:
        parts = domain.split('.')
        # Check all parent domains (e.g. s.youtube.com -> youtube.com)
        is_good = False
        for i in range(len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in tranco_set:
                is_good = True
                break
        
        if is_good:
            to_update.append((ip,))
            
    if to_update:
        print(f"Marking {len(to_update)} existing IPs as known_good...")
        conn.executemany("UPDATE ip_metadata SET is_known_good = 1 WHERE ip = ?", to_update)

    ensure_categorization_schema(conn)
    feed_status.record_feed_status(conn, "tranco", "Tranco Top-Domains", len(domains), "ok", None, 86400)
    conn.commit()
    conn.close()
    print("Tranco update complete.")

if __name__ == "__main__":
    try:
        domains = download_tranco()
        update_db(domains)
    except Exception as e:
        print(f"Error updating Tranco list: {e}")
