# vm/importer/test_dns_sniffer_mdns_ssdp.py
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)
os.environ["NETWATCH_DB"] = db_path

import dns_sniffer
from scapy.all import Ether, IP, UDP, DNS, DNSRR, Raw, raw

# --- mDNS: direct service-type PTR response ---
pkt = (
    Ether(src="11:22:33:44:55:66")
    / IP()
    / UDP(sport=5353, dport=5353)
    / DNS(qr=1, aa=1, an=DNSRR(
        rrname="_airplay._tcp.local.", type=12, rclass=1, ttl=120,
        rdata="LivingRoomSpeaker._airplay._tcp.local.",
    ))
)
wire_pkt = Ether(raw(pkt))
dns_sniffer._handle_mdns(wire_pkt)

entry = dns_sniffer.fingerprint_cache.get("11:22:33:44:55:66")
assert entry is not None, dns_sniffer.fingerprint_cache
assert "_airplay._tcp" in entry["mdns_services"], entry

# --- SSDP: NOTIFY with a MediaRenderer device type ---
ssdp_payload = (
    b"NOTIFY * HTTP/1.1\r\n"
    b"HOST: 239.255.255.250:1900\r\n"
    b"CACHE-CONTROL: max-age=1800\r\n"
    b"NT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
    b"NTS: ssdp:alive\r\n"
    b"USN: uuid:abcd::urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
    b"\r\n"
)
pkt2 = Ether(src="11:22:33:44:55:66") / IP() / UDP(sport=1900, dport=1900) / Raw(load=ssdp_payload)
wire_pkt2 = Ether(raw(pkt2))
dns_sniffer._handle_ssdp(wire_pkt2)

entry2 = dns_sniffer.fingerprint_cache.get("11:22:33:44:55:66")
assert "MediaRenderer" in entry2["ssdp_device_types"], entry2

# --- Flush both into the DB in one go, confirm they land in one row ---
conn = sqlite3.connect(db_path)
conn.executescript((Path(__file__).parent / "schema.sql").read_text())
conn.commit()
conn.close()

dns_sniffer.flush_cache()

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
row = conn.execute("SELECT * FROM device_fingerprints WHERE mac = '11:22:33:44:55:66'").fetchone()
conn.close()
assert row is not None
assert row["mdns_services"] == "_airplay._tcp", dict(row)
assert row["ssdp_device_types"] == "MediaRenderer", dict(row)

# --- Regression: malformed ancount must not crash _handle_mdns ---
# A spoofed/malformed mDNS packet can claim more answer records (ancount)
# than are actually present. `rr = dns.an[i]` used to sit outside the
# try/except in _handle_mdns, so an out-of-range index raised an
# uncaught IndexError straight out of dns_callback -- which scapy's
# sniff(prn=...) does not catch, killing the whole daemon.
pkt_bad = (
    Ether(src="aa:aa:aa:aa:aa:aa")
    / IP()
    / UDP(sport=5353, dport=5353)
    / DNS(qr=1, aa=1, an=DNSRR(
        rrname="_airplay._tcp.local.", type=12, rclass=1, ttl=120,
        rdata="LivingRoomSpeaker._airplay._tcp.local.",
    ))
)
wire_pkt_bad = Ether(raw(pkt_bad))
wire_pkt_bad[DNS].ancount = 2  # claim 2 answers, only 1 actually present
dns_sniffer._handle_mdns(wire_pkt_bad)  # must not raise

# --- Regression: QU (unicast-response-requested) mDNS responses use
# sport=5353 but an ephemeral dport, not dport=5353. The dispatch check
# in dns_callback must catch these too (tested here directly against
# _handle_mdns, since that's the function the dispatch fix routes to). ---
pkt_qu = (
    Ether(src="22:33:44:55:66:77")
    / IP()
    / UDP(sport=5353, dport=54321)
    / DNS(qr=1, aa=1, an=DNSRR(
        rrname="_airplay._tcp.local.", type=12, rclass=1, ttl=120,
        rdata="QUSpeaker._airplay._tcp.local.",
    ))
)
wire_pkt_qu = Ether(raw(pkt_qu))
dns_sniffer._handle_mdns(wire_pkt_qu)

entry_qu = dns_sniffer.fingerprint_cache.get("22:33:44:55:66:77")
assert entry_qu is not None, dns_sniffer.fingerprint_cache
assert "_airplay._tcp" in entry_qu["mdns_services"], entry_qu

os.unlink(db_path)
print("test_dns_sniffer_mdns_ssdp.py: OK")
