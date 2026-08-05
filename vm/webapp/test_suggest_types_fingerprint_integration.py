# vm/webapp/test_suggest_types_fingerprint_integration.py
# Same TestClient-against-temp-DB pattern as test_suggest_types_endpoint.py.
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
conn.execute("CREATE TABLE IF NOT EXISTS ip_mac_mapping (ip TEXT PRIMARY KEY, mac TEXT, updated_at INTEGER)")
# device_fingerprints is likewise created lazily (by db.get_conn(), via
# ensure_device_fingerprint_schema()) rather than living in schema.sql --
# create it up front so the test can seed a row before the first request.
conn.execute(
    """CREATE TABLE IF NOT EXISTS device_fingerprints (
           mac                TEXT PRIMARY KEY,
           dhcp_vendor_class  TEXT,
           dhcp_hostname      TEXT,
           dhcp_param_list    TEXT,
           mdns_services      TEXT,
           ssdp_device_types  TEXT,
           updated_at         INTEGER NOT NULL
       )"""
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path
os.environ["NETWATCH_GATEWAY_IP"] = "192.168.10.254"
os.chdir(Path(__file__).parent)

if not os.path.isdir("/opt/netwatch/captures"):
    import types
    _fake_capture = types.ModuleType("capture")
    for _name in ("start_capture", "get_status", "get_preview", "get_file_path",
                  "list_captures", "stop_capture", "delete_capture"):
        setattr(_fake_capture, _name, lambda *a, **k: None)
    import sys
    sys.modules["capture"] = _fake_capture

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

now = int(time.time())
conn = sqlite3.connect(db_path)
conn.execute(
    "INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, proto, bytes, packets, first_seen, last_seen) "
    "VALUES ('192.168.10.60', '192.168.10.254', 12345, 80, 'tcp', 100, 1, ?, ?)",
    (now, now),
)
# A MAC with NO OUI-rule match (unknown/placeholder prefix) but a
# device_fingerprints row with an mDNS AirPlay announcement -- proves the
# fingerprint stage wins even when OUI/hostname would return nothing.
conn.execute(
    "INSERT INTO ip_mac_mapping (ip, mac, updated_at) VALUES ('192.168.10.60', 'DE:AD:BE:EF:00:01', ?)",
    (now,),
)
conn.execute(
    "INSERT INTO device_fingerprints (mac, mdns_services, updated_at) VALUES ('DE:AD:BE:EF:00:01', '_airplay._tcp', ?)",
    (now,),
)
conn.commit()
conn.close()

r = client.post("/api/devices/suggest-types")
assert r.status_code == 200, r.text
data = r.json()
assert data == {"suggested": 1, "skipped": 0, "remaining": 0}, data

conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
row = conn.execute(
    "SELECT device_type, device_type_source FROM ip_metadata WHERE ip = '192.168.10.60'"
).fetchone()
conn.close()
assert row is not None
assert row["device_type"] == "Streaming-Gerät", dict(row)
assert row["device_type_source"] == "ai", dict(row)

os.unlink(db_path)
print("test_suggest_types_fingerprint_integration.py: OK")
