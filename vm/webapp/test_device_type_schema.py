import os
import sqlite3
import tempfile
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

conn = db.get_conn()
cols = [row[1] for row in conn.execute("PRAGMA table_info(ip_metadata)")]
assert "device_type_source" in cols, cols

# Idempotent: calling get_conn() again must not raise.
conn.close()
conn2 = db.get_conn()
cols2 = [row[1] for row in conn2.execute("PRAGMA table_info(ip_metadata)")]
assert cols2.count("device_type_source") == 1, cols2
conn2.close()

print("test_device_type_schema.py: OK")
