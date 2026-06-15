import os
import sqlite3
import tempfile
import time
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())

import categorization_schema as cs
cs.ensure_categorization_schema(conn)

now = int(time.time())

# 1) UT1 match via parent-domain walk: domain_category_map has "facebook.com" -> Social Media (2)
conn.execute(
    "INSERT INTO domain_category_map (domain, category_id, source, updated_at) VALUES ('facebook.com', 2, 'ut1', ?)",
    (now,),
)
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at) "
    "VALUES ('1.1.1.1', 'US', 1, 'Meta', 'static.facebook.com', 0, 0, ?)",
    (now,),
)

# 2) Cloud-org heuristic: org contains "Amazon", no UT1 match
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at) "
    "VALUES ('2.2.2.2', 'US', 2, 'Amazon.com Inc', 'unrelated.example', 0, 0, ?)",
    (now,),
)

# 3) Manual override: must NOT be touched
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at, "
    "url_category_id, url_category_source) VALUES ('3.3.3.3', 'US', 3, 'Acme', 'facebook.com', 0, 0, ?, 5, 'manual')",
    (now,),
)

# 4) No match at all, no domain -> stays Uncategorized
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at) "
    "VALUES ('4.4.4.4', 'DE', 4, 'Some Hoster', NULL, 0, 0, ?)",
    (now,),
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path
os.environ.pop("CLOUDFLARE_RADAR_TOKEN", None)  # ensure step 3 is skipped in test

import categorize_ips

categorize_ips.main()

conn = sqlite3.connect(db_path)
row = conn.execute("SELECT url_category_id, url_category_source FROM ip_metadata WHERE ip = '1.1.1.1'").fetchone()
assert row == (2, "ut1"), row

row = conn.execute("SELECT url_category_id, url_category_source FROM ip_metadata WHERE ip = '2.2.2.2'").fetchone()
assert row == (17, "cloud_org"), row

row = conn.execute("SELECT url_category_id, url_category_source FROM ip_metadata WHERE ip = '3.3.3.3'").fetchone()
assert row == (5, "manual"), row  # untouched

row = conn.execute("SELECT url_category_id, url_category_source FROM ip_metadata WHERE ip = '4.4.4.4'").fetchone()
assert row == (None, None), row

status = conn.execute("SELECT status FROM feed_status WHERE name = 'categorize_ips'").fetchone()
assert status == ("ok",), status

conn.close()
os.unlink(db_path)
print("OK")
