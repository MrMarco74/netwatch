# vm/importer/test_dns_sniffer_dhcp.py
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
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, raw

# Build a realistic DHCPDISCOVER and dissect it from raw wire bytes, so
# field types (bytes vs list) match what real capture produces -- NOT
# what you'd get from just constructing layers in Python without a
# raw()/re-dissect round-trip.
pkt = (
    Ether(src="aa:bb:cc:dd:ee:ff")
    / IP()
    / UDP(sport=68, dport=67)
    / BOOTP(chaddr=b"\xaa\xbb\xcc\xdd\xee\xff")
    / DHCP(options=[
        ("message-type", "discover"),
        ("hostname", "my-test-host"),
        ("vendor_class_id", "MSFT 5.0"),
        ("param_req_list", [1, 3, 6, 15, 119, 252]),
        "end",
    ])
)
wire_pkt = Ether(raw(pkt))

dns_sniffer._handle_dhcp(wire_pkt)

entry = dns_sniffer.fingerprint_cache.get("AA:BB:CC:DD:EE:FF")
assert entry is not None, dns_sniffer.fingerprint_cache
assert entry["dhcp_hostname"] == "my-test-host", entry
assert entry["dhcp_vendor_class"] == "MSFT 5.0", entry
assert entry["dhcp_param_list"] == "1,3,6,15,119,252", entry

# Now exercise the actual flush path end-to-end against a real (temp) DB.
conn = sqlite3.connect(db_path)
conn.executescript((Path(__file__).parent / "schema.sql").read_text())
conn.commit()
conn.close()

dns_sniffer.flush_cache()

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
row = conn.execute("SELECT * FROM device_fingerprints WHERE mac = 'AA:BB:CC:DD:EE:FF'").fetchone()
conn.close()
assert row is not None, "expected a device_fingerprints row"
assert row["dhcp_hostname"] == "my-test-host", dict(row)
assert row["dhcp_vendor_class"] == "MSFT 5.0", dict(row)
assert row["dhcp_param_list"] == "1,3,6,15,119,252", dict(row)

assert dns_sniffer.fingerprint_cache == {}, "flush_cache() must clear fingerprint_cache"

# Regression: a DHCP server reply (BOOTREPLY, op=2) echoing option 12
# must NOT be attributed to the server's own MAC -- _handle_dhcp should
# skip anything that isn't a client request (BOOTREQUEST, op=1).
reply_pkt = (
    Ether(src="11:22:33:44:55:66")
    / IP()
    / UDP(sport=67, dport=68)
    / BOOTP(op=2, chaddr=b"\xaa\xbb\xcc\xdd\xee\xff")
    / DHCP(options=[
        ("message-type", "ack"),
        ("hostname", "server-echoed-name"),
        ("vendor_class_id", "some-server-vendor"),
        "end",
    ])
)
wire_reply_pkt = Ether(raw(reply_pkt))

dns_sniffer._handle_dhcp(wire_reply_pkt)

assert dns_sniffer.fingerprint_cache.get("11:22:33:44:55:66") is None, \
    f"server BOOTREPLY must not create a fingerprint entry: {dns_sniffer.fingerprint_cache}"

os.unlink(db_path)
print("test_dns_sniffer_dhcp.py: OK")
