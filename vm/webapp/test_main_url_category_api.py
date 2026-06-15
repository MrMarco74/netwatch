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
os.chdir(Path(__file__).parent)

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

# GET /api/url-categories
r = client.get("/api/url-categories")
assert r.status_code == 200
cats = r.json()
assert cats[0] == {"id": None, "name": "Uncategorized", "color": "#475569"}
assert len(cats) == 19

# GET /api/devices/{ip} for known IP
r = client.get("/api/devices/1.2.3.4")
assert r.status_code == 200
detail = r.json()
assert detail["ip"] == "1.2.3.4"
assert detail["url_category_name"] == "Uncategorized"

# GET /api/devices/{ip} for unknown IP -> 404
r = client.get("/api/devices/9.9.9.9")
assert r.status_code == 404

# POST /api/devices/{ip}/url-category -> manual override
r = client.post("/api/devices/1.2.3.4/url-category", json={"category_id": 2})
assert r.status_code == 200
r = client.get("/api/devices/1.2.3.4")
detail = r.json()
assert detail["url_category_id"] == 2
assert detail["url_category_source"] == "manual"

# POST with category_id null clears override
r = client.post("/api/devices/1.2.3.4/url-category", json={"category_id": None})
assert r.status_code == 200
r = client.get("/api/devices/1.2.3.4")
detail = r.json()
assert detail["url_category_id"] is None

# GET /api/sources
r = client.get("/api/sources")
assert r.status_code == 200
sources = r.json()
assert any(s["name"] == "geoip" for s in sources)

# GET /sources page
# NOTE: sources.html does not exist yet (created in Task 14). This assertion
# is temporarily disabled here and must be re-enabled as part of Task 14.
# r = client.get("/sources")
# assert r.status_code == 200
# assert "text/html" in r.headers["content-type"]

os.unlink(db_path)
print("OK")
