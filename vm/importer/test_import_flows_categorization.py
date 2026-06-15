import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)
os.unlink(db_path)  # import_flows.py creates it fresh

empty_dir = tempfile.mkdtemp()

env = dict(os.environ)
env["NETWATCH_DB"] = db_path
env["NETWATCH_NFCAPD_DIR"] = empty_dir

script = Path(__file__).parent / "import_flows.py"
result = subprocess.run(
    [sys.executable, str(script)],
    env=env, capture_output=True, text=True, timeout=120,
)
assert result.returncode == 0, f"import_flows.py failed:\n{result.stdout}\n{result.stderr}"

conn = sqlite3.connect(db_path)
rows = conn.execute("SELECT COUNT(*) FROM url_categories").fetchone()[0]
assert rows == 18, f"expected 18 url_categories, got {rows}"
cols = {row[1] for row in conn.execute("PRAGMA table_info(ip_metadata)")}
assert "url_category_id" in cols
conn.close()

os.unlink(db_path)
print("OK")
