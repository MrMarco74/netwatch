#!/usr/bin/env python3
import json
import os
import sys
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

# Suppress insecure request warnings
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# --- Configuration ---
UNIFI_HOST = os.environ.get("NETWATCH_UNIFI_HOST", "192.168.10.49")
UNIFI_PORT = int(os.environ.get("NETWATCH_UNIFI_PORT", "11443"))
UNIFI_API_KEY = os.environ.get("NETWATCH_UNIFI_API_KEY", "")
UNIFI_SITE = os.environ.get("NETWATCH_UNIFI_SITE", "default")
UNIFI_VERIFY = False

NETWATCH_API = os.environ.get("NETWATCH_API_URL", "http://192.168.10.50:8080/api/devices")

def infer_device_type(oui, hostname):
    oui = (oui or "").lower()
    hostname = (hostname or "").lower()
    
    if "apple" in oui or "iphone" in hostname or "ipad" in hostname or "mac" in hostname:
        return "Apple Device"
    if "samsung" in oui or "galaxy" in hostname:
        return "Samsung Device"
    if "amazon" in oui or "kindle" in hostname or "fire" in hostname:
        return "Amazon Device"
    if "google" in oui or "chromecast" in hostname:
        return "Google Device"
    if "nintendo" in oui:
        return "Nintendo Console"
    if "sony" in oui or "playstation" in hostname:
        return "Sony Device"
    if "microsoft" in oui or "xbox" in hostname:
        return "Xbox Console"
    
    return "WiFi Client"

def infer_category(device_type):
    dt = device_type.lower()
    if "apple" in dt or "samsung" in dt or "google" in dt:
        return 8 # Mobile (or 6 for Clients, but Mobile is good for Apple/Samsung phones/tablets)
    if "amazon" in dt or "console" in dt or "chromecast" in dt:
        return 4 # MultiMedia
    return 6 # Clients

def main():
    print(f"Fetching clients from UniFi API ({UNIFI_HOST})...")
    url = f"https://{UNIFI_HOST}:{UNIFI_PORT}/proxy/network/api/s/{UNIFI_SITE}/stat/alluser"
    
    try:
        r = requests.get(url, headers={"X-API-KEY": UNIFI_API_KEY}, verify=UNIFI_VERIFY, timeout=10)
        r.raise_for_status()
        clients = r.json().get("data", [])
    except Exception as e:
        print(f"Error connecting to UniFi: {e}")
        sys.exit(1)
        
    print(f"Found {len(clients)} clients in UniFi.")
    
    updated_count = 0
    for client in clients:
        ip = client.get("last_ip")
        if not ip:
            continue
            
        mac = client.get("mac", "")
        hostname = client.get("hostname") or client.get("name") or ""
        oui = client.get("oui", "")
        
        device_type = infer_device_type(oui, hostname)
        category_id = infer_category(device_type)
        
        # Build metadata payload
        payload = {}
        if hostname:
            # We map Unifi's hostname to os_name if we don't have an OS, just to have it visible, 
            # OR we use device_type. Netwatch has os_name and device_type.
            payload["os_name"] = hostname
        else:
            payload["os_name"] = oui if oui else "Unknown OS"
            
        payload["device_type"] = f"{device_type} (Unifi)"
        
        try:
            # Update metadata
            res = requests.post(f"{NETWATCH_API}/{ip}/metadata", json=payload, timeout=5)
            if res.status_code == 200:
                updated_count += 1
                
                # Also try to set category if it makes sense
                requests.post(f"{NETWATCH_API}/{ip}/category", json={"category_id": category_id}, timeout=5)
        except Exception as e:
            print(f"Failed to update Netwatch for {ip}: {e}")
            
    print(f"Successfully updated {updated_count} active/known IPs in Netwatch.")

if __name__ == "__main__":
    main()
