#!/usr/bin/env python3
"""Poll FritzBox WAN traffic counters via TR-064 SOAP and store in SQLite.

Run periodically (every minute) via netwatch-fritzpoller.timer. The LAN flow
mirror never sees post-NAT internet traffic on this network (the >1Gbit WAN
uplink runs through a switch outside the mirrored port range), so this is the
only source for total internet up-/downstream.

This FritzBox model (cable, no GetAddonInfos) exposes cumulative counters via
GetTotalBytesSent/GetTotalBytesReceived and current bitrates via
X_AVM-DE_GetOnlineMonitor (us_current_bps/ds_current_bps, in bit/s).
"""
import os
import sqlite3
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import requests
from requests.auth import HTTPDigestAuth

DB_PATH = Path(os.environ.get("NETWATCH_DB", "/var/lib/netwatch/flows.db"))
SCHEMA_PATH = Path(__file__).parent / "schema.sql"
RETENTION_DAYS = int(os.environ.get("NETWATCH_RETENTION_DAYS", "30"))

FRITZ_HOST = os.environ.get("NETWATCH_FRITZ_HOST", "192.168.10.1")
FRITZ_PORT = int(os.environ.get("NETWATCH_FRITZ_PORT", "49000"))
FRITZ_USER = os.environ.get("NETWATCH_FRITZ_USER", "admin")
FRITZ_PASSWORD = os.environ.get("NETWATCH_FRITZ_PASSWORD", "")

SERVICE_TYPE = "urn:dslforum-org:service:WANCommonInterfaceConfig:1"
CONTROL_PATH = "/upnp/control/wancommonifconfig1"


def soap_request(action: str, args: dict[str, str] | None = None) -> dict:
    url = f"http://{FRITZ_HOST}:{FRITZ_PORT}{CONTROL_PATH}"
    headers = {
        "Content-Type": 'text/xml; charset="utf-8"',
        "SoapAction": f"{SERVICE_TYPE}#{action}",
    }
    arg_xml = "".join(f"<{k}>{v}</{k}>" for k, v in (args or {}).items())
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <u:{action} xmlns:u="{SERVICE_TYPE}">{arg_xml}</u:{action}>
  </s:Body>
</s:Envelope>"""

    response = requests.post(
        url, data=body, headers=headers,
        auth=HTTPDigestAuth(FRITZ_USER, FRITZ_PASSWORD), timeout=5,
    )
    response.raise_for_status()

    root = ET.fromstring(response.text)
    result = {}
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag.startswith("New") and elem.text is not None:
            result[tag] = elem.text
    return result


def main() -> None:
    bytes_sent = int(soap_request("GetTotalBytesSent")["NewTotalBytesSent"])
    bytes_received = int(soap_request("GetTotalBytesReceived")["NewTotalBytesReceived"])
    # X_AVM-DE_GetOnlineMonitor returns each *_current_bps value as a
    # comma-separated history (one sample/second); the last entry is the
    # most recent.
    monitor = soap_request("X_AVM-DE_GetOnlineMonitor", {"NewSyncGroupIndex": "0"})
    rate_sent = int(monitor["Newus_current_bps"].split(",")[-1]) // 8
    rate_received = int(monitor["Newds_current_bps"].split(",")[-1]) // 8

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA_PATH.read_text())
    now = int(time.time())
    conn.execute(
        """INSERT OR REPLACE INTO wan_traffic
           (ts, bytes_sent, bytes_received, rate_sent, rate_received)
           VALUES (?, ?, ?, ?, ?)""",
        (now, bytes_sent, bytes_received, rate_sent, rate_received),
    )
    conn.execute("DELETE FROM wan_traffic WHERE ts < ?", (now - RETENTION_DAYS * 86400,))
    conn.commit()
    conn.close()

    print(f"WAN: send={rate_sent} B/s receive={rate_received} B/s "
          f"(total sent={bytes_sent} received={bytes_received})")


if __name__ == "__main__":
    main()
