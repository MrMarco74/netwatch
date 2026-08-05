# vm/webapp/test_suggest_types_endpoint.py
# Follows the exact pattern in test_main_url_category_api.py: temp sqlite DB
# via NETWATCH_DB set before importing main, fastapi.testclient.TestClient
# against main.app.
#
# Note: db.DB_PATH is resolved once at import time from NETWATCH_DB, so
# (unlike NETWATCH_DB itself) it can't be swapped mid-test -- both cases
# below share the one temp DB file, just populated in stages.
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

# ip_mac_mapping is created lazily by dns_sniffer.py, not part of
# schema.sql -- create it here so the "known device with matching MAC
# vendor rule" case below actually has a MAC to look up, same as prod
# once dns_sniffer.py has run at least once.
conn.execute("CREATE TABLE IF NOT EXISTS ip_mac_mapping (ip TEXT PRIMARY KEY, mac TEXT, updated_at INTEGER)")
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path
os.environ["NETWATCH_GATEWAY_IP"] = "192.168.10.254"  # keep .1 out of the "is gateway" skip
os.chdir(Path(__file__).parent)

# capture.py creates /opt/netwatch/captures as a module-level side effect on
# import, which requires root outside the deployed container. Unrelated to
# what's under test here (suggest-types), so stub it out rather than
# requiring elevated privileges just to import main.py in a dev sandbox.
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

# Empty DB / no candidate devices -> 200 with all-zero counters.
r = client.post("/api/devices/suggest-types")
assert r.status_code == 200, r.text
assert r.json() == {"suggested": 0, "skipped": 0, "remaining": 0}, r.json()

# Now add one known LAN device with an empty device_type and a MAC whose
# vendor prefix (B827EB, from data/oui.json -- "Raspberry Pi Foundation")
# matches categorize.py's Raspberry Pi rule (vendor-only match, no
# hostname regex needed) -> the rule-based pass should short-circuit
# before any LLM call. No respx mock is registered anywhere in this file,
# so an accidental network call to Ollama would hang/fail loudly rather
# than silently pass.
now = int(time.time())
conn = sqlite3.connect(db_path)
conn.execute(
    "INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, proto, bytes, packets, first_seen, last_seen) "
    "VALUES ('192.168.10.50', '192.168.10.254', 12345, 80, 'tcp', 100, 1, ?, ?)",
    (now, now),
)
conn.execute(
    "INSERT INTO ip_mac_mapping (ip, mac, updated_at) VALUES ('192.168.10.50', 'B8:27:EB:11:22:33', ?)",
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
    "SELECT device_type, device_type_source FROM ip_metadata WHERE ip = '192.168.10.50'"
).fetchone()
conn.close()
assert row is not None, "expected ip_metadata row for 192.168.10.50"
assert row["device_type"] == "Raspberry Pi", dict(row)
assert row["device_type_source"] == "ai", dict(row)

os.unlink(db_path)
print("test_suggest_types_endpoint.py: OK")
