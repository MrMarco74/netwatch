import sys

path = 'vm/importer/schema.sql'
with open(path, 'r') as f:
    content = f.read()

new_tables = """
-- Security Alerts from various modules (Suricata, DNS, Analytics)
CREATE TABLE IF NOT EXISTS security_alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       INTEGER NOT NULL,
    severity        TEXT NOT NULL,
    source          TEXT NOT NULL,
    target          TEXT,
    description     TEXT NOT NULL,
    detail          TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts ON security_alerts(timestamp);

-- Auto-Discovered internal services
CREATE TABLE IF NOT EXISTS discovered_services (
    ip              TEXT NOT NULL,
    port            INTEGER NOT NULL,
    proto           TEXT NOT NULL,
    first_seen      INTEGER NOT NULL,
    last_seen       INTEGER NOT NULL,
    confidence      INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (ip, port, proto)
);
"""

if 'security_alerts' not in content:
    with open(path, 'a') as f:
        f.write("\n" + new_tables)
