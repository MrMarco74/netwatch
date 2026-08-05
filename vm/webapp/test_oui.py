import oui

assert oui.lookup_vendor("f8:0d:ac:1c:e8:5e") == "HP Inc.", oui.lookup_vendor("f8:0d:ac:1c:e8:5e")
assert oui.lookup_vendor("F8-0D-AC-1C-E8-5E") == "HP Inc."
assert oui.lookup_vendor("ff:ff:ff:ff:ff:ff") is None
assert oui.lookup_vendor(None) is None
assert oui.lookup_vendor("") is None

print("test_oui.py: OK")
