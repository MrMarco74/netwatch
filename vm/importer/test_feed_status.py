import os
import sqlite3
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())

import categorization_schema as cs
cs.ensure_categorization_schema(conn)
conn.commit()

import feed_status as fs

# first call: ok, sets last_run + last_success
fs.record_feed_status(conn, "tranco", "Tranco Top-Domains", 100000, "ok", None, 86400, now=1000)
conn.commit()
row = conn.execute(
    "SELECT label, last_run, last_success, record_count, status, message, interval_seconds "
    "FROM feed_status WHERE name = 'tranco'"
).fetchone()
assert row == ("Tranco Top-Domains", 1000, 1000, 100000, "ok", None, 86400), row

# second call: error — last_run advances, last_success is preserved (COALESCE)
fs.record_feed_status(conn, "tranco", "Tranco Top-Domains", None, "error", "timeout", 86400, now=2000)
conn.commit()
row = conn.execute(
    "SELECT last_run, last_success, record_count, status, message FROM feed_status WHERE name = 'tranco'"
).fetchone()
assert row == (2000, 1000, None, "error", "timeout"), row

# third call: ok again — last_success advances to new now
fs.record_feed_status(conn, "tranco", "Tranco Top-Domains", 100500, "ok", None, 86400, now=3000)
conn.commit()
row = conn.execute(
    "SELECT last_run, last_success, record_count, status FROM feed_status WHERE name = 'tranco'"
).fetchone()
assert row == (3000, 3000, 100500, "ok"), row

conn.close()
os.unlink(db_path)
print("OK")
