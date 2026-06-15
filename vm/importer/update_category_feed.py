#!/usr/bin/env python3
"""Download the UT1 (Université Toulouse 1 Capitole) blacklist and populate
domain_category_map. Run daily via netwatch-ut1.timer.
"""
import io
import os
import sqlite3
import tarfile
import time
import urllib.request

from categorization_schema import ensure_categorization_schema
import feed_status

DB_PATH = os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db")
UT1_URL = "https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz"

# UT1 squidGuard folder name -> url_categories.id.
# Folders not listed here are skipped. Cloud/CDN/Hosting (17) is never
# populated from UT1 (see categorize_ips.py's cloud-org heuristic instead).
UT1_CATEGORY_MAP = {
    "publicite": 1, "redirector": 1,
    "social_networks": 2, "chat": 2,
    "audio_video": 3, "radio": 3, "webradio": 3, "manga": 3,
    "games": 4,
    "gambling": 5, "arjel": 5,
    "adult": 6, "mixed_adult": 6, "lingerie": 6,
    "shopping": 7,
    "press": 8, "fakenews": 8, "celebrity": 8,
    "filehosting": 9, "download": 9, "warez": 9,
    "malware": 10, "phishing": 10, "hacking": 10, "ddos": 10,
    "dangerous_material": 10, "stalkerware": 10,
    "vpn": 11, "proxy": 11, "strict_redirector": 11, "doh": 11,
    "bank": 12, "finance": 12,
    "education": 13, "examen_resultats": 13,
    "jobsearch": 14,
    "dating": 15,
    "webmail": 16,
    "associations_religieuses": 18, "sect": 18,
}


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def parse_tar_bytes(data):
    """Parse a UT1 blacklists.tar.gz byte string into {domain: category_id}.

    Each category is a top-level folder containing a `domains` file
    (one domain per line, '#'-prefixed lines and blanks ignored).
    Folders not present in UT1_CATEGORY_MAP are skipped.
    """
    result = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            parts = member.name.split("/")
            if len(parts) < 2 or parts[-1] != "domains":
                continue
            folder = parts[-2]
            category_id = UT1_CATEGORY_MAP.get(folder)
            if category_id is None:
                continue
            f = tar.extractfile(member)
            if f is None:
                continue
            for line in f.read().decode("utf-8", errors="ignore").splitlines():
                domain = line.strip()
                if not domain or domain.startswith("#"):
                    continue
                result[domain] = category_id
    return result


def download_and_parse():
    req = urllib.request.Request(UT1_URL, headers={"User-Agent": "netwatch/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read()
    return parse_tar_bytes(data)


def update_db(mapping):
    conn = get_db_connection()
    ensure_categorization_schema(conn)
    now = int(time.time())
    conn.execute("DELETE FROM domain_category_map WHERE source = 'ut1'")
    conn.executemany(
        "INSERT INTO domain_category_map (domain, category_id, source, updated_at) VALUES (?, ?, 'ut1', ?)",
        [(domain, cat_id, now) for domain, cat_id in mapping.items()],
    )
    feed_status.record_feed_status(conn, "ut1_categories", "UT1 Categories", len(mapping), "ok", None, 86400, now=now)
    conn.commit()
    conn.close()


def main():
    try:
        mapping = download_and_parse()
    except Exception as e:
        conn = get_db_connection()
        ensure_categorization_schema(conn)
        feed_status.record_feed_status(conn, "ut1_categories", "UT1 Categories", None, "error", str(e), 86400)
        conn.commit()
        conn.close()
        print(f"UT1 category feed update failed: {e}")
        return

    update_db(mapping)
    print(f"Updated domain_category_map with {len(mapping)} UT1 domain mappings.")


if __name__ == "__main__":
    main()
