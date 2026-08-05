"""Adds device_type_source to ip_metadata. Mirrors the no-migration-
framework pattern in categorization_schema.py: ALTER TABLE wrapped in
try/except OperationalError, idempotent, caller commits."""
import sqlite3

DEVICE_TYPE_COLUMNS = [
    ("device_type_source", "TEXT"),  # NULL | 'manual' | 'ai'
]


def ensure_device_type_schema(conn):
    for col_name, col_def in DEVICE_TYPE_COLUMNS:
        try:
            conn.execute(f"ALTER TABLE ip_metadata ADD COLUMN {col_name} {col_def}")
        except sqlite3.OperationalError:
            pass
