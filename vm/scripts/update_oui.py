"""One-off/occasional script to regenerate webapp/data/oui.json from the
IEEE MA-L registry. Not run at deploy time or runtime -- re-run by hand
every so often and commit the updated JSON.

Usage: python3 update_oui.py
"""
import json
import re
import urllib.request
from pathlib import Path

OUI_URL = "https://standards-oui.ieee.org/oui/oui.txt"
OUTPUT_PATH = Path(__file__).parent.parent / "webapp" / "data" / "oui.json"

LINE_RE = re.compile(r"^([0-9A-F]{6})\s+\(hex\)\s+(.+)$")


def fetch_and_parse() -> dict[str, str]:
    with urllib.request.urlopen(OUI_URL, timeout=30) as resp:
        text = resp.read().decode("utf-8", errors="replace")

    table: dict[str, str] = {}
    for line in text.splitlines():
        m = LINE_RE.match(line.strip())
        if not m:
            continue
        prefix, vendor = m.group(1), m.group(2).strip()
        table[prefix] = vendor
    return table


def main():
    table = fetch_and_parse()
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(table, ensure_ascii=False, indent=0, sort_keys=True))
    print(f"Wrote {len(table)} OUI entries to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
