CREATE TABLE IF NOT EXISTS flows (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    proto       TEXT    NOT NULL,
    src_ip      TEXT    NOT NULL,
    src_port    INTEGER NOT NULL DEFAULT 0,
    dst_ip      TEXT    NOT NULL,
    dst_port    INTEGER NOT NULL DEFAULT 0,
    packets     INTEGER NOT NULL DEFAULT 0,
    bytes       INTEGER NOT NULL DEFAULT 0,
    src_file    TEXT
);

CREATE INDEX IF NOT EXISTS idx_flows_last_seen  ON flows(last_seen);
CREATE INDEX IF NOT EXISTS idx_flows_src_dst_ts ON flows(src_ip, dst_ip, last_seen);
CREATE INDEX IF NOT EXISTS idx_flows_dst_ip     ON flows(dst_ip, last_seen);

CREATE TABLE IF NOT EXISTS imported_files (
    filename    TEXT PRIMARY KEY,
    imported_at INTEGER NOT NULL
);

-- Reverse-DNS / classification cache for IPs seen in flows. hostname is NULL
-- if no PTR record exists (e.g. unresolvable IPv6 privacy addresses).
CREATE TABLE IF NOT EXISTS hostnames (
    ip          TEXT PRIMARY KEY,
    hostname    TEXT,
    resolved_at INTEGER NOT NULL
);

-- User-defined hostnames to override reverse DNS results (e.g., for 'localhost' entries)
CREATE TABLE IF NOT EXISTS custom_hostnames (
    ip          TEXT PRIMARY KEY,
    hostname    TEXT
);

-- FritzBox WAN traffic, polled via TR-064 (WANCommonInterfaceConfig#GetAddonInfos).
-- Captures total internet up-/downstream independent of the LAN mirror, which
-- never sees post-NAT internet traffic on this network.
CREATE TABLE IF NOT EXISTS wan_traffic (
    ts              INTEGER PRIMARY KEY,
    bytes_sent      INTEGER NOT NULL,
    bytes_received  INTEGER NOT NULL,
    rate_sent       INTEGER NOT NULL,
    rate_received   INTEGER NOT NULL
);

-- IP Metadata: GeoIP, Domain (from DNS sniffing), and Threat classification
CREATE TABLE IF NOT EXISTS ip_metadata (
    ip              TEXT PRIMARY KEY,
    country         TEXT,
    asn             TEXT,
    org             TEXT,
    domain          TEXT,
    threat_level    INTEGER NOT NULL DEFAULT 0,
    is_known_good   INTEGER NOT NULL DEFAULT 0,
    switch_port     TEXT,
    os_name         TEXT,
    device_type     TEXT,
    updated_at      INTEGER NOT NULL
);

-- Known Malicious IPs from external Threat Intel feeds
CREATE TABLE IF NOT EXISTS threat_ips (
    ip              TEXT PRIMARY KEY,
    source          TEXT NOT NULL,
    added_at        INTEGER NOT NULL
);

-- Tranco Top Domains (Whitelist)
CREATE TABLE IF NOT EXISTS tranco_domains (
    domain          TEXT PRIMARY KEY
);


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

-- User-defined device categories (for the /clients page) and the
-- per-client assignment to one of them.
CREATE TABLE IF NOT EXISTS device_categories (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    color       TEXT NOT NULL DEFAULT '#64748b',
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS device_category_assignments (
    ip          TEXT PRIMARY KEY,
    category_id INTEGER NOT NULL REFERENCES device_categories(id) ON DELETE CASCADE
);

-- Known Good Rules (Allowlist for specific IP, port, and schedule)
CREATE TABLE IF NOT EXISTS known_good_rules (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip       TEXT,
    dest_ip         TEXT,
    dest_port       INTEGER,
    service         TEXT,
    time_schedule   TEXT,
    is_active       INTEGER NOT NULL DEFAULT 1,
    ai_suggested    INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
);
