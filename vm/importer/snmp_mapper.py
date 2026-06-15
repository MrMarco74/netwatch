#!/usr/bin/env python3
"""Poll TP-Link Switch for MAC/Port associations via SNMP and update Netwatch DB.

This correlates IP addresses to physical Switch Ports by:
1. Resolving IP -> MAC (via local ARP cache and Switch ARP table).
2. Resolving MAC -> Bridge Port (via dot1dTpFdbPort).
3. Resolving Bridge Port -> IfIndex -> IfName (via dot1dBasePortIfIndex and ifDescr).
"""
import os
import re
import sqlite3
import subprocess
import time
from pathlib import Path

from categorization_schema import ensure_categorization_schema
import feed_status

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))
SWITCH_IP = os.environ.get("NETWATCH_SWITCH_IP", "192.168.10.2")
SNMP_COMMUNITY = os.environ.get("NETWATCH_SNMP_COMMUNITY", "public")

def snmp_walk(oid: str) -> dict[str, str]:
    """Run snmpwalk and return a dict of {sub-oid: value}."""
    cmd = ["snmpwalk", "-v2c", "-c", SNMP_COMMUNITY, "-On", SWITCH_IP, oid]
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        if res.returncode != 0:
            return {}
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return {}

    parsed = {}
    for line in res.stdout.splitlines():
        if " = " in line:
            key, val = line.split(" = ", 1)
            # Remove the base OID prefix if present
            key = key.strip()
            if key.startswith(oid):
                key = key[len(oid):].lstrip(".")
            # Clean up value (e.g., "Hex-STRING: 30 B5 C2 7E EF 9A" or "INTEGER: 5")
            val = val.split(": ", 1)[-1].strip()
            if "Hex-STRING:" in line or "STRING:" in line:
                val = val.replace('"', '').replace(' ', ':').lower()
            parsed[key] = val
    return parsed

def get_arp_table() -> dict[str, str]:
    """Return dict mapping IP -> MAC from local ARP cache."""
    ip_to_mac = {}
    try:
        res = subprocess.run(["ip", "neigh"], stdout=subprocess.PIPE, text=True, timeout=5)
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[3] == "lladdr":
                ip = parts[0]
                mac = parts[4].lower()
                ip_to_mac[ip] = mac
    except Exception:
        pass
    return ip_to_mac

def mac_to_oid_suffix(mac: str) -> str:
    """Convert '00:11:22:33:44:55' to '0.17.34.51.68.85'."""
    try:
        return ".".join(str(int(p, 16)) for p in mac.split(":"))
    except ValueError:
        return ""

def main():
    # 1. Get MAC-to-BridgePort
    # .1.3.6.1.2.1.17.4.3.1.2 returns {mac_decimal_suffix: bridge_port}
    mac_to_bport_raw = snmp_walk(".1.3.6.1.2.1.17.4.3.1.2")
    
    # We need to reverse the key from OID suffix back to MAC address.
    # Actually, the key is the MAC address in decimal notation.
    # On VLAN-aware switches, the index might be vlanId.mac1.mac2... (7 parts) instead of 6.
    mac_to_bport = {}
    for suffix, port in mac_to_bport_raw.items():
        parts = suffix.split(".")
        if len(parts) >= 6:
            mac_parts = parts[-6:]
            mac_hex = ":".join(f"{int(p):02x}" for p in mac_parts)
            mac_to_bport[mac_hex] = port

    if not mac_to_bport:
        print("No MAC forwarding table found (SNMP failed or empty).")
        return

    # 2. Get BridgePort-to-IfIndex
    # .1.3.6.1.2.1.17.1.4.1.2 returns {bridge_port: ifIndex}
    bport_to_ifindex = snmp_walk(".1.3.6.1.2.1.17.1.4.1.2")

    # 3. Get IfIndex-to-IfName
    # .1.3.6.1.2.1.2.2.1.2 returns {ifIndex: ifName}
    ifindex_to_name = snmp_walk(".1.3.6.1.2.1.2.2.1.2")

    # 4. Map MAC to Port Name
    mac_to_port_name = {}
    for mac, bport in mac_to_bport.items():
        ifindex = bport_to_ifindex.get(bport)
        if ifindex:
            port_name = ifindex_to_name.get(ifindex, f"Port {ifindex}")
            mac_to_port_name[mac] = port_name

    # 5. Get IP to MAC mappings
    ip_to_mac = get_arp_table()
    
    # Also fetch Switch ARP table
    # .1.3.6.1.2.1.4.22.1.2 returns {ifIndex.ip1.ip2.ip3.ip4: mac_hex}
    switch_arp = snmp_walk(".1.3.6.1.2.1.4.22.1.2")
    for suffix, mac in switch_arp.items():
        # suffix is 'ifIndex.X.X.X.X'
        parts = suffix.split(".")
        if len(parts) >= 5:
            ip = ".".join(parts[-4:])
            ip_to_mac[ip] = mac.replace(" ", ":").lower()

    # 6. Build IP to Port Name mapping
    ip_to_port = {}
    for ip, mac in ip_to_mac.items():
        if mac in mac_to_port_name:
            ip_to_port[ip] = mac_to_port_name[mac]

    if not ip_to_port:
        print("No IPs matched to Switch Ports.")
        return

    # 7. Update Database
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    now = int(time.time())
    
    updates = 0
    for ip, port_name in ip_to_port.items():
        # Clean port name string e.g. "gigabitEthernet 1/0/5" -> "Gi1/0/5"
        clean_port = port_name.replace("gigabitEthernet", "Gi").replace("fastEthernet", "Fa").strip()
        
        conn.execute(
            """INSERT INTO ip_metadata (ip, switch_port, updated_at) 
               VALUES (?, ?, ?)
               ON CONFLICT(ip) DO UPDATE SET 
               switch_port = excluded.switch_port,
               updated_at = excluded.updated_at""",
            (ip, clean_port, now)
        )
        updates += 1

    ensure_categorization_schema(conn)
    feed_status.record_feed_status(conn, "snmp_mapper", "SNMP Switch-Port Mapping", updates, "ok", None, 300)
    conn.commit()
    conn.close()

    print(f"Updated {updates} IP-to-SwitchPort mappings in database.")

if __name__ == "__main__":
    main()
