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
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

now = int(time.time())

conn = db.get_conn()
# ok, recent -> "ok"
conn.execute(
    "INSERT INTO feed_status (name, label, last_run, last_success, record_count, status, message, interval_seconds) "
    "VALUES ('tranco', 'Tranco Top-Domains', ?, ?, 1000000, 'ok', NULL, 86400)",
    (now, now),
)
# ok, but stale (last_success older than 2x interval) -> "stale"
conn.execute(
    "INSERT INTO feed_status (name, label, last_run, last_success, record_count, status, message, interval_seconds) "
    "VALUES ('threat_intel', 'FireHOL Threat-Feeds', ?, ?, 50000, 'ok', NULL, 86400)",
    (now, now - 3 * 86400),
)
# error -> "error" regardless of last_success age
conn.execute(
    "INSERT INTO feed_status (name, label, last_run, last_success, record_count, status, message, interval_seconds) "
    "VALUES ('ut1_categories', 'UT1 Categories', ?, ?, NULL, 'error', 'timeout', 86400)",
    (now, now - 3 * 86400),
)
conn.commit()
conn.close()

sources = db.sources_status()
by_name = {s["name"]: s for s in sources}

assert by_name["tranco"]["status"] == "ok", by_name["tranco"]
assert by_name["threat_intel"]["status"] == "stale", by_name["threat_intel"]
assert by_name["ut1_categories"]["status"] == "error", by_name["ut1_categories"]
assert by_name["ut1_categories"]["message"] == "timeout"

# synthetic geoip row appended
assert by_name["geoip"]["label"] == "GeoIP-Datenbank"
assert by_name["geoip"]["record_count"] is None
assert by_name["geoip"]["interval_seconds"] is None
assert by_name["geoip"]["status"] in ("static", "error")  # "error" if mmdb file missing in test env

os.unlink(db_path)
print("OK")
