import io
import os
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path

os.environ["NETWATCH_DB"] = "/tmp/_unused_for_parse_test.db"  # not used by parse_tar_bytes

import update_category_feed as ucf

# Build an in-memory UT1-style tar.gz: one mapped folder, one unmapped folder.
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tar:
    def add_file(name, content):
        data = content.encode("utf-8")
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    add_file("social_networks/domains", "facebook.com\n# comment\n\ntwitter.com\n")
    add_file("totally_unknown_folder/domains", "foo.com\n")

tar_bytes = buf.getvalue()

mapping = ucf.parse_tar_bytes(tar_bytes)
assert mapping == {"facebook.com": 2, "twitter.com": 2}, mapping  # Social Media = 2
assert "foo.com" not in mapping

# Now test update_db against a real temp DB
fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)

SCHEMA_PATH = Path(__file__).parent / "schema.sql"
conn = sqlite3.connect(db_path)
conn.executescript(SCHEMA_PATH.read_text())
conn.close()

os.environ["NETWATCH_DB"] = db_path
import importlib
importlib.reload(ucf)

ucf.update_db(mapping)

conn = sqlite3.connect(db_path)
rows = dict(conn.execute("SELECT domain, category_id FROM domain_category_map WHERE source = 'ut1'").fetchall())
assert rows == {"facebook.com": 2, "twitter.com": 2}, rows

status = conn.execute("SELECT status, record_count FROM feed_status WHERE name = 'ut1_categories'").fetchone()
assert status == ("ok", 2), status

conn.close()
os.unlink(db_path)
print("OK")
