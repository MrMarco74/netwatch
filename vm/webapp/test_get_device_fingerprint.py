import os
import sqlite3
import tempfile
import time
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent.parent / "importer" / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

# No MAC / no row -> None
assert db.get_device_fingerprint(None) is None
assert db.get_device_fingerprint("AA:BB:CC:DD:EE:FF") is None

conn = db.get_conn()
conn.execute(
    "INSERT INTO device_fingerprints (mac, dhcp_vendor_class, dhcp_hostname, mdns_services, updated_at) "
    "VALUES ('AA:BB:CC:DD:EE:FF', 'MSFT 5.0', 'my-host', '_airplay._tcp', ?)",
    (int(time.time()),),
)
conn.commit()
conn.close()

fp = db.get_device_fingerprint("AA:BB:CC:DD:EE:FF")
assert fp is not None
assert fp["dhcp_vendor_class"] == "MSFT 5.0", fp
assert fp["dhcp_hostname"] == "my-host", fp
assert fp["mdns_services"] == "_airplay._tcp", fp
assert fp["dhcp_param_list"] is None, fp

# Regression: dns_sniffer.py writes device_fingerprints.mac uppercased
# (packet[Ether].src.upper()), while ip_mac_mapping.mac (fed into
# get_device_fingerprint() by main.py's _mac_for_device()) is populated
# from scapy's raw dissection, which produces LOWERCASE MACs. The lookup
# must normalize case the same way oui.lookup_vendor() does, or every
# real-world lookup silently returns None.
conn = db.get_conn()
conn.execute(
    "INSERT INTO device_fingerprints (mac, dhcp_vendor_class, dhcp_hostname, mdns_services, updated_at) "
    "VALUES ('AA:BB:CC:DD:EE:99', 'MSFT 5.0', 'other-host', '_airplay._tcp', ?)",
    (int(time.time()),),
)
conn.commit()
conn.close()

fp_case = db.get_device_fingerprint("aa:bb:cc:dd:ee:99")
assert fp_case is not None, "lowercase MAC lookup must match uppercase-stored row"
assert fp_case["dhcp_vendor_class"] == "MSFT 5.0", fp_case

print("test_get_device_fingerprint.py: OK")
