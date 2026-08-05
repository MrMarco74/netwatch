import categorize

# Vendor-only rule
assert categorize.suggest_device_type_rule_based("DC:A6:32:11:22:33", "somehost") == "Netzwerk-Gerät"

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
    result = asyncio.run(categorize.suggest_device_type("DC:A6:32:11:22:33", "somehost", _FAKE_CFG))
    assert result == ("Netzwerk-Gerät", "oui"), result


test_llm_fallback_success()
test_llm_fallback_unreachable()
test_llm_fallback_null_response()
test_llm_fallback_non_dict_content()
test_llm_fallback_non_string_device_type()
test_rule_match_skips_llm_entirely()

print("test_categorize.py (LLM fallback): OK")
