#!/usr/bin/env python3
"""Sync OS and Device Type from Cyberpulse to Netwatch.

Fetches data from Cyberpulse's internal API and updates the local ip_metadata table.
"""
import json
import os
import sqlite3
import time
import urllib.request
import urllib.error
from pathlib import Path

from categorization_schema import ensure_categorization_schema
import feed_status

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))
CYBERPULSE_URL = os.environ.get("CYBERPULSE_URL", "http://192.168.10.48:5000")
CYBERPULSE_TOKEN = os.environ.get("CYBERPULSE_TOKEN", "cyberpulse_internal")

def fetch_cyberpulse_data():
    url = f"{CYBERPULSE_URL}/api/export/assets?token={CYBERPULSE_TOKEN}"
    req = urllib.request.Request(url)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            return data
    except urllib.error.URLError as e:
        print(f"Failed to connect to Cyberpulse: {e}")
        return []
    except json.JSONDecodeError as e:
        print(f"Failed to parse Cyberpulse JSON: {e}")
        return []

def clean_device_type(dt_str):
    """Clean Cyberpulse's device type if it's a tuple string like '("Generic Device",,0.1)'."""
    if not dt_str or dt_str == "Unknown":
        return None
    if dt_str.startswith('("') and '",' in dt_str:
        # Extract the first part of the tuple (e.g. 'Generic Device')
        return dt_str.split('",')[0].replace('("', '').replace('"', '')
    return dt_str

def main():
    assets = fetch_cyberpulse_data()
    if not assets:
        return

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    now = int(time.time())
    
    updates = 0
    for asset in assets:
        ip = asset.get('ip')
        os_name = asset.get('os_name')
        if os_name == "Unknown": os_name = None
        device_type = clean_device_type(asset.get('device_type'))
        
        if not ip: continue
        if not os_name and not device_type: continue
        
        # We use INSERT ... ON CONFLICT(ip) DO UPDATE to ensure the row exists
        conn.execute(
            """INSERT INTO ip_metadata (ip, os_name, device_type, updated_at) 
               VALUES (?, ?, ?, ?)
               ON CONFLICT(ip) DO UPDATE SET 
               os_name = COALESCE(excluded.os_name, os_name),
               device_type = COALESCE(excluded.device_type, device_type),
               updated_at = excluded.updated_at""",
            (ip, os_name, device_type, now)
        )
        updates += 1

    ensure_categorization_schema(conn)
    feed_status.record_feed_status(conn, "cyberpulse", "Cyberpulse OS/Device-Type Sync", updates, "ok", None, 300)
    conn.commit()
    conn.close()
    print(f"Updated {updates} OS/Device Type mappings from Cyberpulse.")

if __name__ == "__main__":
    main()
