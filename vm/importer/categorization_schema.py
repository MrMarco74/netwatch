"""Shared URL/IP category taxonomy + schema helpers (categorization feature).

Mirrors the existing no-migration-framework pattern: tables are created with
CREATE TABLE IF NOT EXISTS, seed rows with INSERT OR IGNORE, and new columns
on existing tables via ALTER TABLE wrapped in try/except OperationalError.
"""
import sqlite3

# (id, name, color) — Zscaler/Bluecoat-style curated taxonomy.
# NULL / no ip_metadata.url_category_id = "Uncategorized" (handled in webapp db.py).
URL_CATEGORIES = [
    (1, "Advertising & Tracking", "#f97316"),
    (2, "Social Media", "#3b82f6"),
    (3, "Streaming & Media", "#a855f7"),
    (4, "Gaming", "#ec4899"),
    (5, "Gambling", "#eab308"),
    (6, "Adult Content", "#be123c"),
    (7, "Shopping & E-Commerce", "#14b8a6"),
    (8, "News & Press", "#64748b"),
    (9, "File Sharing", "#f59e0b"),
    (10, "Malware & Phishing", "#dc2626"),
    (11, "VPN & Proxy", "#6366f1"),
    (12, "Finance & Banking", "#16a34a"),
    (13, "Education", "#0ea5e9"),
    (14, "Job Search", "#84cc16"),
    (15, "Dating", "#f472b6"),
    (16, "Webmail & Communication", "#06b6d4"),
    (17, "Cloud / CDN / Hosting", "#94a3b8"),
    (18, "Religion & Associations", "#a3a3a3"),
]

CATEGORY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS url_categories (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,
    color   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_category_map (
    domain      TEXT PRIMARY KEY,
    category_id INTEGER NOT NULL REFERENCES url_categories(id),
    source      TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS feed_status (
    name             TEXT PRIMARY KEY,
    label            TEXT NOT NULL,
    last_run         INTEGER,
    last_success     INTEGER,
    record_count     INTEGER,
    status           TEXT,
    message          TEXT,
    interval_seconds INTEGER NOT NULL
);
"""

# New ip_metadata columns: (name, type/constraint suffix for ADD COLUMN)
IP_METADATA_COLUMNS = [
    ("url_category_id", "INTEGER REFERENCES url_categories(id)"),
    ("url_category_source", "TEXT"),
    ("url_category_checked_at", "INTEGER"),
]


def ensure_categorization_schema(conn):
    """Idempotently create category tables, seed url_categories, add ip_metadata columns.

    Does NOT commit — caller is responsible for conn.commit().
    """
    conn.executescript(CATEGORY_SCHEMA_SQL)
    conn.executemany(
        "INSERT OR IGNORE INTO url_categories (id, name, color) VALUES (?, ?, ?)",
        URL_CATEGORIES,
    )
    for col_name, col_def in IP_METADATA_COLUMNS:
        try:
            conn.execute(f"ALTER TABLE ip_metadata ADD COLUMN {col_name} {col_def}")
        except sqlite3.OperationalError:
            pass
