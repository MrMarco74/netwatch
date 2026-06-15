import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent.parent / "importer" / "schema.sql"
sys.path.insert(0, str(Path(__file__).parent.parent / "importer"))
from categorization_schema import ensure_categorization_schema  # noqa: E402

conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
ensure_categorization_schema(conn)

now = int(time.time())
# external IP, classified as Cloud/CDN/Hosting (17)
conn.execute(
    "INSERT INTO ip_metadata (ip, country, asn, org, domain, threat_level, is_known_good, "
    "url_category_id, url_category_source, updated_at) "
    "VALUES ('1.2.3.4', 'US', 13335, 'Cloudflare', 'example.com', 0, 0, 17, 'cloud_org', ?)",
    (now,),
)
conn.execute(
    "INSERT INTO flows (first_seen, last_seen, proto, src_ip, src_port, dst_ip, dst_port, packets, bytes, src_file) "
    "VALUES (?, ?, 'tcp', '192.168.10.50', 1234, '1.2.3.4', 443, 10, 5000, 'test')",
    (now - 60, now),
)
conn.commit()
conn.close()

os.environ["NETWATCH_DB"] = db_path

import db

# graph_data: external node carries category fields
g = db.graph_data("1h", now - 3600, now)
node = next(n["data"] for n in g["nodes"] if n["data"]["id"] == "1.2.3.4")
assert node["url_category_id"] == 17, node
assert node["url_category_name"] == "Cloud / CDN / Hosting", node
assert node["url_category_color"] == "#94a3b8", node

# internal_graph_data: LAN nodes get Uncategorized defaults, no KeyError
gi = db.internal_graph_data("1h", now - 3600, now)
for n in gi["nodes"]:
    data = n["data"]
    assert data["url_category_id"] is None
    assert data["url_category_name"] == "Uncategorized"

# topology_data: device node carries category fields (if present)
topo = db.topology_data("1h", now - 3600, now)
dev = next((n["data"] for n in topo["nodes"] if n["data"]["id"] == "1.2.3.4"), None)
if dev is not None:
    assert dev["url_category_name"] == "Cloud / CDN / Hosting", dev

# external_targets: row carries category fields
targets = db.external_targets("1h", start=now - 3600, end=now)
t = next(x for x in targets if x["ip"] == "1.2.3.4")
assert t["url_category_id"] == 17, t
assert t["url_category_name"] == "Cloud / CDN / Hosting", t

os.unlink(db_path)
print("OK")
