import sys
import os
from scapy.utils import PcapReader, PcapWriter
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
import geoip2.database
from db import get_conn, make_is_lan_func

def main():
    if len(sys.argv) < 5:
        print("Usage: capture_filter.py <is_country: 1|0> <target> <output_pcap> <max_mb>")
        sys.exit(1)

    is_country = sys.argv[1] == "1"
    target = sys.argv[2]
    output_pcap = sys.argv[3]
    max_bytes = int(sys.argv[4]) * 1024 * 1024

    geoip_reader = None
    is_lan = None
    if is_country:
        geoip_path = "/opt/netwatch/importer/GeoLite2-Country.mmdb"
        if os.path.exists(geoip_path):
            geoip_reader = geoip2.database.Reader(geoip_path)
        conn = get_conn()
        is_lan = make_is_lan_func(conn)

    bytes_written = 0

    with PcapReader(sys.stdin.buffer) as pcap_in, PcapWriter(output_pcap, append=False, sync=True) as pcap_out:
        for pkt in pcap_in:
            write_pkt = False
            
            if not is_country:
                write_pkt = True
            else:
                if IP in pkt:
                    src, dst = pkt[IP].src, pkt[IP].dst
                elif IPv6 in pkt:
                    src, dst = pkt[IPv6].src, pkt[IPv6].dst
                else:
                    continue
                
                external_ip = src if not is_lan(src) else (dst if not is_lan(dst) else None)
                if external_ip and geoip_reader:
                    try:
                        match = geoip_reader.country(external_ip)
                        if match and match.country.iso_code and match.country.iso_code.lower() == target.lower():
                            write_pkt = True
                    except Exception:
                        pass
            
            if write_pkt:
                pcap_out.write(pkt)
                # Approximate byte count
                bytes_written += len(pkt)
                if bytes_written >= max_bytes:
                    break

    if geoip_reader:
        geoip_reader.close()

if __name__ == "__main__":
    main()
