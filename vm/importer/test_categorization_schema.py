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

# url_categories seeded with all 18 rows
rows = conn.execute("SELECT id, name, color FROM url_categories ORDER BY id").fetchall()
assert len(rows) == 18, f"expected 18 categories, got {len(rows)}"
assert rows[0] == (1, "Advertising & Tracking", "#f97316"), rows[0]
assert rows[1] == (2, "Social Media", "#3b82f6"), rows[1]
assert rows[16] == (17, "Cloud / CDN / Hosting", "#94a3b8"), rows[16]
assert rows[17] == (18, "Religion & Associations", "#a3a3a3"), rows[17]

# new ip_metadata columns exist
cols = {row[1] for row in conn.execute("PRAGMA table_info(ip_metadata)")}
assert "url_category_id" in cols
assert "url_category_source" in cols
assert "url_category_checked_at" in cols

# domain_category_map and feed_status tables exist
conn.execute("SELECT * FROM domain_category_map")
conn.execute("SELECT * FROM feed_status")

# idempotent: calling again does not raise and does not duplicate seed rows
cs.ensure_categorization_schema(conn)
rows2 = conn.execute("SELECT COUNT(*) FROM url_categories").fetchone()[0]
assert rows2 == 18, f"re-running duplicated rows: {rows2}"

conn.close()
os.unlink(db_path)
print("OK")
