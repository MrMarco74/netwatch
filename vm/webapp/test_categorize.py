import categorize

# Vendor-only rule
assert categorize.suggest_device_type_rule_based("00:15:6D:11:22:33", "somehost") == "Netzwerk-Gerät"

# Vendor + hostname rule
assert categorize.suggest_device_type_rule_based("00:16:CB:11:22:33", "Marcos-iPhone") == "Smartphone"

# Hostname-only rule (vendor unknown/irrelevant)
assert categorize.suggest_device_type_rule_based(None, "office-printer-2") == "Drucker"
assert categorize.suggest_device_type_rule_based("AA:BB:CC:11:22:33", "living-room-tv") == "Smart-TV / Streaming"

# No match at all
assert categorize.suggest_device_type_rule_based("AA:BB:CC:11:22:33", "random-host-1") is None
assert categorize.suggest_device_type_rule_based(None, None) is None

print("test_categorize.py (rule-based): OK")

import asyncio
import httpx
import respx

_FAKE_CFG = {"ollama_url": "http://fake-ollama:11435", "ollama_token": "", "ollama_model": "test-model"}


@respx.mock
def test_llm_fallback_success():
    respx.post("http://fake-ollama:11435/api/chat").mock(
        return_value=httpx.Response(200, json={"message": {"content": '{"device_type": "Spielekonsole"}'}})
    )
    result = asyncio.run(categorize.suggest_device_type("AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG))
    assert result == ("Spielekonsole", "llm"), result


@respx.mock
def test_llm_fallback_unreachable():
    respx.post("http://fake-ollama:11435/api/chat").mock(side_effect=httpx.ConnectError("refused"))
    result = asyncio.run(categorize.suggest_device_type("AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG))
    assert result == (None, None), result


@respx.mock
def test_llm_fallback_null_response():
    respx.post("http://fake-ollama:11435/api/chat").mock(
        return_value=httpx.Response(200, json={"message": {"content": '{"device_type": null}'}})
    )
    result = asyncio.run(categorize.suggest_device_type("AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG))
    assert result == (None, None), result


@respx.mock
def test_llm_fallback_non_dict_content():
    # content is the JSON string "null" -> json.loads gives Python None,
    # not a dict, so .get("device_type") would raise AttributeError if
    # not handled -- must still degrade to (None, None), never raise.
    respx.post("http://fake-ollama:11435/api/chat").mock(
        return_value=httpx.Response(200, json={"message": {"content": "null"}})
    )
    result = asyncio.run(categorize.suggest_device_type("AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG))
    assert result == (None, None), result


@respx.mock
def test_llm_fallback_non_string_device_type():
    # format:"json" only guarantees valid JSON, not a string value -- a
    # list here must not reach db.set_device_type_suggestion() (which would
    # raise sqlite3.ProgrammingError, uncaught by main.py's except clauses).
    respx.post("http://fake-ollama:11435/api/chat").mock(
        return_value=httpx.Response(200, json={"message": {"content": '{"device_type": ["a", "b"]}'}})
    )
    result = asyncio.run(categorize.suggest_device_type("AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG))
    assert result == (None, None), result


def test_rule_match_skips_llm_entirely():
    # No respx mock is registered for this call (no @respx.mock decorator).
    # If the rule-based short-circuit broke and this fell through to the
    # LLM path, the final assert below would fail because the LLM branch
    # can't produce ("Netzwerk-Gerät", "oui") -- that's what this verifies.
    result = asyncio.run(categorize.suggest_device_type("00:15:6D:11:22:33", "somehost", _FAKE_CFG))
    assert result == ("Netzwerk-Gerät", "oui"), result


test_llm_fallback_success()
test_llm_fallback_unreachable()
test_llm_fallback_null_response()
test_llm_fallback_non_dict_content()
test_llm_fallback_non_string_device_type()
test_rule_match_skips_llm_entirely()

print("test_categorize.py (LLM fallback): OK")

# --- Fingerprint rule stage (Task 5) ---

# mDNS service match
assert categorize.suggest_device_type_from_fingerprint(
    {"mdns_services": "_airplay._tcp", "ssdp_device_types": None, "dhcp_vendor_class": None}
) == "Streaming-Gerät"

# SSDP device-type match (case-insensitive)
assert categorize.suggest_device_type_from_fingerprint(
    {"mdns_services": None, "ssdp_device_types": "mediarenderer", "dhcp_vendor_class": None}
) == "Streaming-Gerät"

# DHCP vendor-class substring match
assert categorize.suggest_device_type_from_fingerprint(
    {"mdns_services": None, "ssdp_device_types": None, "dhcp_vendor_class": "MSFT 5.0"}
) == "Computer"

# No match anywhere -> None
assert categorize.suggest_device_type_from_fingerprint(
    {"mdns_services": "_something-unknown._tcp", "ssdp_device_types": "SomeOtherType", "dhcp_vendor_class": "unknown-vendor"}
) is None

# Empty/None fingerprint -> None
assert categorize.suggest_device_type_from_fingerprint(None) is None
assert categorize.suggest_device_type_from_fingerprint({}) is None

# suggest_device_type short-circuits on fingerprint match before touching
# OUI/hostname rules or the LLM -- mac/hostname below don't match any
# RULES entry, and no respx mock is registered, so this only passes if
# the fingerprint check actually wins first.
result = asyncio.run(categorize.suggest_device_type(
    "AA:BB:CC:11:22:33", "random-host-1", _FAKE_CFG,
    fingerprint={"mdns_services": "_airplay._tcp", "ssdp_device_types": None, "dhcp_vendor_class": None},
))
assert result == ("Streaming-Gerät", "fingerprint"), result

# No fingerprint (default None) -> falls through to existing rule-based path unchanged
result2 = asyncio.run(categorize.suggest_device_type("00:15:6D:11:22:33", "somehost", _FAKE_CFG))
assert result2 == ("Netzwerk-Gerät", "oui"), result2

print("test_categorize.py (fingerprint rules): OK")
