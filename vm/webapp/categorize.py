"""Device-type suggestion pipeline for /clients: cheap rule-based pass
first (MAC vendor + hostname), LLM fallback only when inconclusive.
Mirrors the Ollama call pattern main.py uses for /api/analyze."""
import json
import logging
import re

import httpx

from oui import lookup_vendor

log = logging.getLogger("netwatch.categorize")

# (vendor_substring_lower, hostname_regex_or_None) -> device_type.
# First match wins. Extend as real-world hostnames/vendors show gaps --
# not meant to be exhaustive, the LLM fallback covers the rest.
RULES: list[tuple["str | None", "re.Pattern | None", str]] = [
    ("ubiquiti", None, "Netzwerk-Gerät"),
    ("raspberry pi", None, "Raspberry Pi"),
    ("apple", re.compile(r"iphone", re.I), "Smartphone"),
    ("apple", re.compile(r"ipad", re.I), "Tablet"),
    ("apple", re.compile(r"macbook|imac", re.I), "Computer"),
    (None, re.compile(r"printer|epson|brother", re.I), "Drucker"),
    (None, re.compile(r"\bnas\b|synology|qnap", re.I), "NAS"),
    (None, re.compile(r"switch", re.I), "Netzwerk-Switch"),
    (None, re.compile(r"\bap\b|access.?point", re.I), "Access Point"),
    (None, re.compile(r"cam(era)?\b", re.I), "Kamera"),
    (None, re.compile(r"tv\b|firetv|chromecast|roku", re.I), "Smart-TV / Streaming"),
]

SUGGESTED_VOCABULARY = sorted({r[2] for r in RULES})


def suggest_device_type_rule_based(mac: str | None, hostname: str | None) -> str | None:
    vendor = (lookup_vendor(mac) or "").lower()
    host = hostname or ""
    for vendor_sub, host_re, device_type in RULES:
        if vendor_sub is not None and vendor_sub not in vendor:
            continue
        if host_re is not None and not host_re.search(host):
            continue
        return device_type
    return None


LLM_SYSTEM_PROMPT = f"""\
Du hilfst dabei, Geräte in einem privaten Heimnetzwerk anhand von \
MAC-Hersteller und Hostname zu klassifizieren.

Antworte AUSSCHLIESSLICH mit einem JSON-Objekt exakt dieser Form:
{{"device_type": "Kurzer Gerätetyp auf Deutsch, 1-3 Wörter"}}

Beispiele für übliche Typen (keine feste Liste, nutze was am besten passt): \
{", ".join(SUGGESTED_VOCABULARY)}.

Wenn du keine sinnvolle Vermutung treffen kannst, antworte mit \
{{"device_type": null}}. Erfinde nichts, das nicht aus Hersteller/Hostname \
ableitbar ist.
"""


async def _suggest_device_type_llm(
    vendor: str | None, hostname: str | None, ollama_config: dict
) -> str | None:
    user_prompt = f"Hersteller: {vendor or 'unbekannt'}\nHostname: {hostname or 'unbekannt'}"
    headers = (
        {"Authorization": f"Bearer {ollama_config['ollama_token']}"}
        if ollama_config.get("ollama_token")
        else {}
    )
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{ollama_config['ollama_url']}/api/chat",
                headers=headers,
                json={
                    "model": ollama_config["ollama_model"],
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": LLM_SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    "stream": False,
                },
            )
            resp.raise_for_status()
            data = resp.json()
        result = json.loads(data["message"]["content"])
        device_type = result.get("device_type")
        if not isinstance(device_type, str) or not device_type.strip():
            return None
        # Defensive cap -- format:"json" only constrains valid JSON, not a
        # sane string length, and this value flows straight into a DB TEXT
        # column via set_device_type_suggestion(). 100 chars is generous
        # for a "1-3 words" device type per the system prompt.
        return device_type.strip()[:100]
    except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError) as exc:
        log.warning("LLM device-type suggestion failed: %s", exc)
        return None


async def suggest_device_type(
    mac: str | None, hostname: str | None, ollama_config: dict
) -> tuple[str | None, str | None]:
    rule_result = suggest_device_type_rule_based(mac, hostname)
    if rule_result:
        return rule_result, "oui"

    vendor = lookup_vendor(mac)
    llm_result = await _suggest_device_type_llm(vendor, hostname, ollama_config)
    if llm_result:
        return llm_result, "llm"

    return None, None
