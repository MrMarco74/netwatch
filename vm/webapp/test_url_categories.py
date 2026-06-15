import os
import sqlite3
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent.parent / "importer" / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, updated_at) "
    "VALUES ('1.2.3.4', 'US', 13335, 'Cloudflare', 'example.com', 0, 0, 0)"
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

# get_conn() bootstraps url_categories etc.
conn = db.get_conn()
rows = conn.execute("SELECT COUNT(*) FROM url_categories").fetchone()[0]
assert rows == 18, rows
conn.close()

# list_url_categories includes synthetic "Uncategorized" first
cats = db.list_url_categories()
assert cats[0] == {"id": None, "name": "Uncategorized", "color": "#475569"}, cats[0]
assert len(cats) == 19, len(cats)
assert cats[1]["name"] == "Advertising & Tracking"

# ip_detail for unclassified IP
detail = db.ip_detail("1.2.3.4")
assert detail["ip"] == "1.2.3.4"
assert detail["domain"] == "example.com"
assert detail["url_category_id"] is None
assert detail["url_category_name"] == "Uncategorized"
assert detail["url_category_source"] is None

# ip_detail for unknown IP
assert db.ip_detail("9.9.9.9") is None

# set_url_category: manual override
db.set_url_category("1.2.3.4", 17)  # Cloud/CDN/Hosting
detail = db.ip_detail("1.2.3.4")
assert detail["url_category_id"] == 17
assert detail["url_category_name"] == "Cloud / CDN / Hosting"
assert detail["url_category_source"] == "manual"

# set_url_category: clear override (None)
db.set_url_category("1.2.3.4", None)
detail = db.ip_detail("1.2.3.4")
assert detail["url_category_id"] is None
assert detail["url_category_source"] is None

os.unlink(db_path)
print("OK")
