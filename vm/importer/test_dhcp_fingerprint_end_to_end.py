# vm/importer/test_dhcp_fingerprint_end_to_end.py
#
# Regression test for the final whole-branch review finding #1/#4: every
# other test stopped at a single task boundary (sniffer's own DB write,
# OR a hand-seeded row read by db.py, OR a hand-seeded mDNS row through
# the HTTP endpoint) -- none of them ran a realistic DHCP packet through
# the FULL chain: dns_callback/_handle_dhcp -> flush_cache() ->
# db.get_device_fingerprint() -> categorize.suggest_device_type_from_fingerprint(),
# using a MAC in the SAME casing real scapy dissection actually produces
# (lowercase) in ip_mac_mapping. That gap is exactly what let the
# MAC-case mismatch (dns_sniffer.py writes uppercase, ip_mac_mapping is
# lowercase, and the old `WHERE mac = ?` query was case-sensitive) reach
# production undetected: this test FAILS if get_device_fingerprint()
# doesn't normalize case, and PASSES once it does.
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

IMPORTER_DIR = Path(__file__).parent
WEBAPP_DIR = IMPORTER_DIR.parent / "webapp"
sys.path.insert(0, str(IMPORTER_DIR))
sys.path.insert(0, str(WEBAPP_DIR))

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)
os.environ["NETWATCH_DB"] = db_path

SCHEMA_PATH = IMPORTER_DIR / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.commit()
conn.close()

import dns_sniffer  # noqa: E402  (vm/importer)
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, raw  # noqa: E402

import db  # noqa: E402  (vm/webapp)
import categorize  # noqa: E402

# Lowercase, matching what real scapy dissection produces on the wire --
# NOT the uppercase style used in some hand-seeded test fixtures.
CLIENT_MAC_LOWER = "aa:bb:cc:dd:ee:ff"

# --- Build a realistic DHCPDISCOVER (vendor-class "MSFT 5.0") and
# wire-dissect it, same technique as test_dns_sniffer_dhcp.py. ---
pkt = (
    Ether(src=CLIENT_MAC_LOWER)
    / IP()
    / UDP(sport=68, dport=67)
    / BOOTP(op=1, chaddr=b"\xaa\xbb\xcc\xdd\xee\xff")
    / DHCP(options=[
        ("message-type", "discover"),
        ("hostname", "win-laptop"),
        ("vendor_class_id", "MSFT 5.0"),
        ("param_req_list", [1, 3, 6, 15, 119, 252]),
        "end",
    ])
)
wire_pkt = Ether(raw(pkt))

dns_sniffer._handle_dhcp(wire_pkt)
dns_sniffer.flush_cache()

# --- Seed ip_mac_mapping the way the sniffer's ARP/NDP handling actually
# does: a lowercase MAC for the device's IP. ---
conn = sqlite3.connect(db_path)
conn.execute("CREATE TABLE IF NOT EXISTS ip_mac_mapping (ip TEXT PRIMARY KEY, mac TEXT, updated_at INTEGER)")
conn.execute(
    "INSERT INTO ip_mac_mapping (ip, mac, updated_at) VALUES (?, ?, ?)",
    ("192.168.10.42", CLIENT_MAC_LOWER, 0),
)
conn.commit()
conn.close()

# --- Full chain: look up the fingerprint by the lowercase MAC exactly
# like main.py's _mac_for_device() -> db.get_device_fingerprint() does. ---
fingerprint = db.get_device_fingerprint(CLIENT_MAC_LOWER)
assert fingerprint is not None, (
    "get_device_fingerprint() found nothing for the lowercase MAC that "
    "ip_mac_mapping actually stores -- this is the MAC-case mismatch bug"
)
assert fingerprint["dhcp_vendor_class"] == "MSFT 5.0", fingerprint

device_type = categorize.suggest_device_type_from_fingerprint(fingerprint)
assert device_type == "Computer", (
    f"expected DHCP_VENDOR_CLASS_RULES 'msft' rule to resolve to "
    f"'Computer', got {device_type!r} from fingerprint {fingerprint}"
)

os.unlink(db_path)
print("test_dhcp_fingerprint_end_to_end.py: OK")
