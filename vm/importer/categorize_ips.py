"""Auto-classify ip_metadata rows into URL/IP categories (UT1, cloud-org, Cloudflare Radar).

Runs every 5 minutes via analytics.py. Rows with url_category_source = 'manual'
are never modified.
"""
import os
import sqlite3
import time
import urllib.request
import urllib.error
import json
from pathlib import Path

from categorization_schema import ensure_categorization_schema
import feed_status

DB_PATH = os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db")

# Cloud/CDN/Hosting (17) heuristic: case-insensitive substring match on ip_metadata.org
CLOUD_ORG_KEYWORDS = [
    "amazon", "google", "microsoft", "azure", "cloudflare", "akamai",
    "fastly", "ovh", "hetzner", "digitalocean", "oracle cloud", "alibaba",
]
CLOUD_ORG_CATEGORY_ID = 17

CLOUDFLARE_RADAR_TOKEN = os.environ.get("CLOUDFLARE_RADAR_TOKEN")
CLOUDFLARE_MAX_PER_RUN = 25
CLOUDFLARE_RECHECK_SECONDS = 7 * 86400

# Best-effort mapping from Cloudflare Radar category names to url_categories.id.
# Refine against real API responses during rollout.
CLOUDFLARE_CATEGORY_MAP = {
    "Social Networks": 2,
    "Streaming Media": 3,
    "Video Streaming": 3,
    "Online Gaming": 4,
    "Gambling": 5,
    "Adult": 6,
    "Pornography": 6,
    "Online Shopping": 7,
    "E-Commerce": 7,
    "News": 8,
    "File Sharing": 9,
    "Malware": 10,
    "Phishing": 10,
    "Proxy/VPN": 11,
    "VPN": 11,
    "Finance": 12,
    "Banking": 12,
    "Education": 13,
    "Job Search": 14,
    "Dating": 15,
    "Webmail": 16,
    "Email": 16,
    "Cloud Hosting": 17,
    "Religion": 18,
}


def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def parent_domains(domain):
    """Yield domain, then each parent (e.g. 'a.b.example.com' -> that, 'b.example.com', 'example.com', 'com')."""
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        yield ".".join(parts[i:])


def match_ut1(conn, domain):
    """Return category_id from domain_category_map for domain or any parent domain, else None."""
    if not domain:
        return None
    for candidate in parent_domains(domain):
        row = conn.execute(
            "SELECT category_id FROM domain_category_map WHERE domain = ?", (candidate,)
        ).fetchone()
        if row:
            return row[0]
    return None


def match_cloud_org(org):
    """Return CLOUD_ORG_CATEGORY_ID if org matches a known cloud/CDN provider, else None."""
    if not org:
        return None
    org_lower = org.lower()
    for keyword in CLOUD_ORG_KEYWORDS:
        if keyword in org_lower:
            return CLOUD_ORG_CATEGORY_ID
    return None


def cloudflare_lookup(domain):
    """Query Cloudflare Radar for a domain's category. Returns category_id or None.

    Returns None on any error (logged, not raised) or if no category maps.
    """
    url = f"https://api.cloudflare.com/client/v4/radar/ranking/domain/{domain}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {CLOUDFLARE_RADAR_TOKEN}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError, TimeoutError) as e:
        print(f"Cloudflare Radar lookup failed for {domain}: {e}")
        return None

    categories = data.get("result", {}).get("categories") or []
    if not categories:
        return None
    name = categories[0].get("name")
    return CLOUDFLARE_CATEGORY_MAP.get(name)


def main():
    conn = get_db_connection()
    ensure_categorization_schema(conn)
    conn.commit()

    now = int(time.time())

    rows = conn.execute(
        "SELECT ip, domain, org, url_category_id, url_category_checked_at, updated_at "
        "FROM ip_metadata "
        "WHERE url_category_source IS NULL OR url_category_source != 'manual' "
        "ORDER BY updated_at DESC"
    ).fetchall()

    cloudflare_lookups_done = 0
    updated = 0

    for ip, domain, org, cat_id, checked_at, _updated_at in rows:
        new_cat_id = None
        new_source = None

        ut1_cat = match_ut1(conn, domain)
        if ut1_cat is not None:
            new_cat_id, new_source = ut1_cat, "ut1"
        else:
            cloud_cat = match_cloud_org(org)
            if cloud_cat is not None:
                new_cat_id, new_source = cloud_cat, "cloud_org"

        if new_cat_id is not None:
            conn.execute(
                "UPDATE ip_metadata SET url_category_id = ?, url_category_source = ? WHERE ip = ?",
                (new_cat_id, new_source, ip),
            )
            updated += 1
            continue

        # Step 3: Cloudflare Radar (best-effort, capped, only for still-unclassified rows)
        if (
            CLOUDFLARE_RADAR_TOKEN
            and domain
            and cat_id is None
            and cloudflare_lookups_done < CLOUDFLARE_MAX_PER_RUN
            and (checked_at is None or (now - checked_at) > CLOUDFLARE_RECHECK_SECONDS)
        ):
            cf_cat = cloudflare_lookup(domain)
            cloudflare_lookups_done += 1
            if cf_cat is not None:
                conn.execute(
                    "UPDATE ip_metadata SET url_category_id = ?, url_category_source = 'cloudflare', "
                    "url_category_checked_at = ? WHERE ip = ?",
                    (cf_cat, now, ip),
                )
                updated += 1
            else:
                conn.execute(
                    "UPDATE ip_metadata SET url_category_checked_at = ? WHERE ip = ?",
                    (now, ip),
                )

    feed_status.record_feed_status(conn, "categorize_ips", "IP/Domain Categorization", updated, "ok", None, 300, now=now)
    conn.commit()
    conn.close()
    print(f"categorize_ips: updated {updated} rows ({cloudflare_lookups_done} Cloudflare lookups)")


if __name__ == "__main__":
    main()
