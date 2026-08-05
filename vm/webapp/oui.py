"""Bundled MAC-vendor (OUI) lookup. No network calls -- the table is a
static JSON file regenerated occasionally by scripts/update_oui.py and
committed to git."""
import json
import logging
from pathlib import Path

log = logging.getLogger("netwatch.oui")

_DATA_PATH = Path(__file__).parent / "data" / "oui.json"

try:
    _TABLE: dict[str, str] = json.loads(_DATA_PATH.read_text())
except Exception as exc:
    log.warning("failed to load OUI table from %s: %s", _DATA_PATH, exc)
    _TABLE = {}


def lookup_vendor(mac: str | None) -> str | None:
    """mac like 'aa:bb:cc:dd:ee:ff' or 'AA-BB-CC-DD-EE-FF' -> vendor name or None."""
    if not mac:
        return None
    normalized = mac.upper().replace(":", "").replace("-", "")
    if len(normalized) < 6:
        return None
    return _TABLE.get(normalized[:6])
