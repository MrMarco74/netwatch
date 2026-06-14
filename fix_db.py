import sqlite3
import geoip2.database
import ipaddress

conn = sqlite3.connect('/var/lib/netwatch/flows.db')
reader = geoip2.database.Reader('/opt/netwatch/importer/GeoLite2-Country.mmdb')

rows = conn.execute("SELECT ip FROM ip_metadata WHERE country IS NULL").fetchall()
for row in rows:
    ip = row[0]
    try:
        addr = ipaddress.ip_address(ip)
        if not addr.is_private and not addr.is_multicast:
            resp = reader.country(ip)
            country = resp.country.iso_code or resp.registered_country.iso_code
            if country:
                conn.execute("UPDATE ip_metadata SET country = ? WHERE ip = ?", (country, ip))
    except Exception:
        pass

conn.commit()
conn.close()
reader.close()
