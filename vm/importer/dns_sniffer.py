#!/usr/bin/env python3
"""Passive DNS Sniffer.

Listens on the mirror interface for DNS responses (UDP port 53) and extracts
A/AAAA records, caching the mapping in the ip_metadata table. This allows us
to resolve cloud IPs back to the actual domains requested by devices.
"""
import os
import re
import sqlite3
import time
import math
from pathlib import Path
from scapy.all import sniff, DNS, DNSRR, IP, IPv6, ARP, ICMPv6ND_NA, ICMPv6ND_NS, Ether, DHCP, BOOTP, UDP, Raw

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))
INTERFACE = os.environ.get("NETWATCH_INTERFACE", "enx6c1ff76157a7")

# Batch updates to reduce SQLite lock contention
UPDATE_BATCH_SIZE = 50
UPDATE_INTERVAL = 10  # seconds


def calculate_entropy(data):
    if not data: return 0
    entropy = 0
    for x in set(data):
        p_x = float(data.count(x))/len(data)
        entropy += - p_x*math.log(p_x, 2)
    return entropy

dga_alerts = []

cache = {}
mac_cache = {}
last_flush = time.time()
fingerprint_cache = {}


def _default_fingerprint_entry() -> dict:
    """Fresh (never shared) default entry for fingerprint_cache[mac].

    Extracted so _handle_dhcp/_handle_mdns/_handle_ssdp can't drift out of
    sync with each other or with the 5 keys flush_cache() unconditionally
    indexes.
    """
    return {
        "dhcp_vendor_class": None, "dhcp_hostname": None, "dhcp_param_list": None,
        "mdns_services": set(), "ssdp_device_types": set(),
    }


tranco_cache = set()
last_tranco_load = 0

def load_tranco(conn):
    global tranco_cache, last_tranco_load
    try:
        rows = conn.execute("SELECT domain FROM tranco_domains").fetchall()
        tranco_cache = {r[0] for r in rows}
    except sqlite3.OperationalError:
        tranco_cache = set()
    last_tranco_load = time.time()

def is_known_good(domain):
    if not tranco_cache:
        return 0
    parts = domain.split('.')
    for i in range(len(parts) - 1):
        if ".".join(parts[i:]) in tranco_cache:
            return 1
    return 0

def get_db_connection():
    # Retry on locked database
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def flush_cache():
    global cache, mac_cache, last_flush, fingerprint_cache
    if not cache and not mac_cache and not fingerprint_cache:
        return
        
    now = int(time.time())
    rows = [(ip, domain, now) for ip, domain in cache.items()]
    
    try:
        conn = get_db_connection()
        if time.time() - last_tranco_load > 3600:
            load_tranco(conn)
            
        # We only update the domain field, keeping country/threat intact.
        # If the IP doesn't exist, we insert it.
        # We also set is_known_good if the domain is in the Tranco top list.
        rows_with_good = [(ip, domain, 0, is_known_good(domain), now) for ip, domain in cache.items()]
        
        conn.executemany(
            """INSERT INTO ip_metadata (ip, domain, threat_level, is_known_good, updated_at) 
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(ip) DO UPDATE SET 
               domain=excluded.domain, is_known_good=MAX(ip_metadata.is_known_good, excluded.is_known_good), updated_at=excluded.updated_at""",
            rows_with_good
        )
        
        if mac_cache:
            conn.execute("CREATE TABLE IF NOT EXISTS ip_mac_mapping (ip TEXT PRIMARY KEY, mac TEXT, updated_at INTEGER)")
            mac_rows = [(ip, mac, now) for ip, mac in mac_cache.items()]
            conn.executemany(
                "INSERT INTO ip_mac_mapping (ip, mac, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET mac=excluded.mac, updated_at=excluded.updated_at",
                mac_rows
            )

        if fingerprint_cache:
            conn.execute("""CREATE TABLE IF NOT EXISTS device_fingerprints (
                mac                TEXT PRIMARY KEY,
                dhcp_vendor_class  TEXT,
                dhcp_hostname      TEXT,
                dhcp_param_list    TEXT,
                mdns_services      TEXT,
                ssdp_device_types  TEXT,
                updated_at         INTEGER NOT NULL
            )""")
            fp_rows = [
                (mac, e["dhcp_vendor_class"], e["dhcp_hostname"], e["dhcp_param_list"],
                 ",".join(sorted(e["mdns_services"])) or None,
                 ",".join(sorted(e["ssdp_device_types"])) or None,
                 now)
                for mac, e in fingerprint_cache.items()
            ]
            conn.executemany(
                """INSERT INTO device_fingerprints
                   (mac, dhcp_vendor_class, dhcp_hostname, dhcp_param_list, mdns_services, ssdp_device_types, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(mac) DO UPDATE SET
                     dhcp_vendor_class = COALESCE(excluded.dhcp_vendor_class, device_fingerprints.dhcp_vendor_class),
                     dhcp_hostname     = COALESCE(excluded.dhcp_hostname, device_fingerprints.dhcp_hostname),
                     dhcp_param_list   = COALESCE(excluded.dhcp_param_list, device_fingerprints.dhcp_param_list),
                     mdns_services     = COALESCE(excluded.mdns_services, device_fingerprints.mdns_services),
                     ssdp_device_types = COALESCE(excluded.ssdp_device_types, device_fingerprints.ssdp_device_types),
                     updated_at        = excluded.updated_at""",
                fp_rows
            )

        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Failed to flush DNS/MAC cache to DB: {e}")
        
    
    if dga_alerts:
        alert_rows = []
        for domain, entropy, client_ip in dga_alerts:
            desc = "Possible DGA or DNS Tunneling"
            detail = f"Domain: {domain} | Entropy: {entropy:.2f} | Length: {len(domain)}"
            alert_rows.append((now, "high", client_ip, domain, desc, detail))
        
        try:
            conn.executemany(
                "INSERT INTO security_alerts (timestamp, severity, source, target, description, detail) VALUES (?, ?, ?, ?, ?, ?)",
                alert_rows
            )
            conn.commit()
        except Exception as e:
            print(f"Failed to insert DGA alerts: {e}")
        dga_alerts.clear()

    cache.clear()
    mac_cache.clear()
    fingerprint_cache.clear()
    last_flush = time.time()

def _handle_dhcp(packet):
    if not packet.haslayer(Ether):
        return
    # Only client requests (BOOTREQUEST) carry the client's own hostname/
    # vendor-class; server replies (BOOTREPLY, op=2) can echo option 12
    # back and would otherwise mis-attribute it to the server's MAC.
    if not packet.haslayer(BOOTP) or packet[BOOTP].op != 1:
        return
    mac = packet[Ether].src.upper()
    entry = fingerprint_cache.setdefault(mac, _default_fingerprint_entry())
    for opt in packet[DHCP].options:
        if not isinstance(opt, tuple):
            continue
        name, value = opt[0], opt[1]
        try:
            if name == "hostname" and isinstance(value, bytes):
                entry["dhcp_hostname"] = value.decode("utf-8", errors="replace")
            elif name == "vendor_class_id" and isinstance(value, bytes):
                entry["dhcp_vendor_class"] = value.decode("utf-8", errors="replace")
            elif name == "param_req_list" and isinstance(value, list):
                entry["dhcp_param_list"] = ",".join(str(v) for v in value)
        except Exception:
            pass

_MDNS_SERVICE_RE = re.compile(r"(_[a-zA-Z0-9-]+\._(?:tcp|udp))", re.I)


def _handle_mdns(packet):
    if not packet.haslayer(Ether) or not packet.haslayer(DNS):
        return
    mac = packet[Ether].src.upper()
    dns = packet[DNS]
    found = set()
    for i in range(dns.ancount):
        try:
            rr = dns.an[i]
            if not isinstance(rr, DNSRR) or rr.type != 12:  # PTR
                continue
            for field in (rr.rrname, rr.rdata):
                if isinstance(field, bytes):
                    text = field.decode("utf-8", errors="replace")
                    found.update(m.group(1).lower() for m in _MDNS_SERVICE_RE.finditer(text))
        except Exception:
            pass
    if found:
        entry = fingerprint_cache.setdefault(mac, _default_fingerprint_entry())
        entry["mdns_services"].update(found)


_SSDP_DEVICE_TYPE_RE = re.compile(r"urn:schemas-upnp-org:device:([a-zA-Z0-9]+):\d+")


def _handle_ssdp(packet):
    if not packet.haslayer(Ether) or not packet.haslayer(Raw):
        return
    mac = packet[Ether].src.upper()
    try:
        payload = bytes(packet[Raw].load).decode("utf-8", errors="replace")
    except Exception:
        return
    found = set()
    for line in payload.split("\r\n"):
        upper = line.upper()
        if upper.startswith("NT:") or upper.startswith("USN:"):
            m = _SSDP_DEVICE_TYPE_RE.search(line)
            if m:
                found.add(m.group(1))
    if found:
        entry = fingerprint_cache.setdefault(mac, _default_fingerprint_entry())
        entry["ssdp_device_types"].update(found)


def dns_callback(packet):
    global cache, mac_cache, last_flush, fingerprint_cache

    # Process MAC Addresses via ARP and NDP
    if ARP in packet and packet[ARP].op in (1, 2):
        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc
        mac_cache[ip] = mac
    elif IPv6 in packet and (ICMPv6ND_NA in packet or ICMPv6ND_NS in packet):
        ip = packet[IPv6].src
        if Ether in packet and ip != "::":
            mac_cache[ip] = packet[Ether].src
    elif packet.haslayer(DHCP):
        _handle_dhcp(packet)
    elif packet.haslayer(UDP) and 5353 in (packet[UDP].sport, packet[UDP].dport) and packet.haslayer(DNS):
        _handle_mdns(packet)
    elif packet.haslayer(UDP) and packet[UDP].dport == 1900:
        _handle_ssdp(packet)

    # We only care about unicast DNS responses (qr == 1, port 53) for the
    # rest -- explicitly exclude port 5353 (mDNS, handled above) since
    # mDNS responses also have qr==1 and would otherwise be misparsed as
    # regular DNS answers here.
    is_mdns = packet.haslayer(UDP) and 5353 in (packet[UDP].sport, packet[UDP].dport)
    if not packet.haslayer(DNS) or packet[DNS].qr == 0 or is_mdns:
        if (len(cache) >= UPDATE_BATCH_SIZE or len(mac_cache) >= UPDATE_BATCH_SIZE
                or len(fingerprint_cache) >= UPDATE_BATCH_SIZE or (time.time() - last_flush) > UPDATE_INTERVAL):
            flush_cache()
        return
        
    dns = packet[DNS]
    
    # Iterate over all answer records
    for i in range(dns.ancount):
        rr = dns.an[i]
        if isinstance(rr, DNSRR):
            # Type 1 = A (IPv4), Type 28 = AAAA (IPv6)
            if rr.type in (1, 28):
                try:
                    domain = rr.rrname.decode('utf-8').rstrip('.')
                    ip = rr.rdata
                    
                    # Ignore internal PTRs and useless domains
                    if domain.endswith(".arpa") or domain == "localhost":
                        continue
                        
                    
                    # DGA / Tunneling Check
                    if not is_known_good(domain):
                        # Extract the subdomain/base part (remove TLD)
                        parts = domain.split('.')
                        check_str = "".join(parts[:-1]) if len(parts) > 1 else domain
                        ent = calculate_entropy(check_str)
                        # Typical DGA threshold > 4.5, or very long subdomains (>50 chars)
                        if ent > 4.5 or len(check_str) > 50:
                            # We don't have the exact client IP easily from the response packet, 
                            # but we can log the DNS server as source, or "DNS Sniffer"
                            client_ip = packet[IP].dst if IP in packet else "Unknown"
                            dga_alerts.append((domain, ent, client_ip))
                            

                    cache[ip] = domain
                except Exception:
                    pass

    # Flush if we have enough records or enough time passed
    if (len(cache) >= UPDATE_BATCH_SIZE or len(mac_cache) >= UPDATE_BATCH_SIZE
            or len(fingerprint_cache) >= UPDATE_BATCH_SIZE or (time.time() - last_flush) > UPDATE_INTERVAL):
        flush_cache()

def main():
    print(f"Starting DNS Sniffer on interface {INTERFACE}...")
    if not DB_PATH.exists():
        print(f"Warning: Database {DB_PATH} not found. Waiting for importer...")
        
    # BPF filter for DNS traffic + ARP + ICMPv6 (NDP) + DHCP + mDNS + SSDP
    sniff(iface=INTERFACE,
          filter="udp src port 53 or arp or icmp6 or udp port 67 or udp port 68 or udp port 5353 or udp port 1900",
          prn=dns_callback, store=0)

if __name__ == "__main__":
    main()
