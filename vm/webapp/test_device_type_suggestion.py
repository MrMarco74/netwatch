# vm/webapp/test_device_type_suggestion.py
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
conn.execute(
    "INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, proto, bytes, packets, first_seen, last_seen) "
    "VALUES ('192.168.10.50', '192.168.10.1', 12345, 80, 'tcp', 100, 1, ?, ?)",
    (int(time.time()), int(time.time())),
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path
os.environ["NETWATCH_GATEWAY_IP"] = "192.168.10.254"  # keep .1 out of the "is gateway" skip

import db

# set_device_type_suggestion writes device_type + source='ai'
db.set_device_type_suggestion("192.168.10.50", "Netzwerk-Gerät", "oui")
devices = db.device_list()
dev = next(d for d in devices if d["ip"] == "192.168.10.50")
assert dev["device_type"] == "Netzwerk-Gerät", dev
assert dev["device_type_source"] == "ai", dev

# set_device_metadata (the manual-edit path) flips it back to 'manual'
db.set_device_metadata("192.168.10.50", None, "Laptop")
devices = db.device_list()
dev = next(d for d in devices if d["ip"] == "192.168.10.50")
assert dev["device_type"] == "Laptop", dev
assert dev["device_type_source"] == "manual", dev

print("test_device_type_suggestion.py: OK")
