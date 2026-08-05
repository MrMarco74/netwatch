"""Adds the device_fingerprints table (DHCP/mDNS/SSDP signals captured by
dns_sniffer.py, keyed by MAC). Same no-migration-framework pattern as
categorization_schema.py / device_type_schema.py: CREATE TABLE IF NOT
EXISTS, idempotent, caller commits."""

_DDL = """
CREATE TABLE IF NOT EXISTS device_fingerprints (
    mac                TEXT PRIMARY KEY,
    dhcp_vendor_class  TEXT,
    dhcp_hostname      TEXT,
    dhcp_param_list    TEXT,
    mdns_services      TEXT,
    ssdp_device_types  TEXT,
    updated_at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_fingerprints_updated ON device_fingerprints(updated_at);
"""


def ensure_device_fingerprint_schema(conn):
    conn.executescript(_DDL)
