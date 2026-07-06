"""
test_applocker.py — verification gate for unit W04.

Pure-stdlib (xml.etree). Proves:
  1. policy is well-formed XML with an Exe RuleCollection
  2. pre-seal default enforcement is AuditOnly (honors dry-run-until-seal); the
     seal variant can be Enabled
  3. the three high-risk drop-zones (Downloads, LocalAppData, Temp) have DENY rules
  4. the approved browser(s) + system locations have ALLOW rules
  5. rule GUIDs are deterministic AND unique (idempotent re-import, no collisions)

Run:  python windows/gen/test_applocker.py
"""

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import applocker_gen as ag


def _rules(xml_text: str):
    root = ET.fromstring(xml_text)
    coll = root.find("RuleCollection")
    return root, coll, coll.findall("FilePathRule")


def test_wellformed_and_collection():
    root, coll, rules = _rules(ag.build())
    assert root.tag == "AppLockerPolicy"
    assert coll.get("Type") == "Exe"
    assert len(rules) >= 5


def test_default_auditonly_and_seal_enabled():
    _, coll, _ = _rules(ag.build())
    assert coll.get("EnforcementMode") == "AuditOnly"
    _, coll2, _ = _rules(ag.build(enforcement="Enabled"))
    assert coll2.get("EnforcementMode") == "Enabled"


def test_dropzones_denied():
    _, _, rules = _rules(ag.build())
    denied = {r.find("Conditions/FilePathCondition").get("Path")
              for r in rules if r.get("Action") == "Deny"}
    assert r"%OSDRIVE%\Users\*\Downloads\*" in denied
    assert r"%OSDRIVE%\Users\*\AppData\Local\*" in denied
    assert r"%OSDRIVE%\Windows\Temp\*" in denied


def test_approved_and_system_allowed():
    _, _, rules = _rules(ag.build())
    allowed = {r.find("Conditions/FilePathCondition").get("Path")
               for r in rules if r.get("Action") == "Allow"}
    assert r"%WINDIR%\*" in allowed
    assert r"%PROGRAMFILES%\*" in allowed
    # at least one approved browser from config made it in
    assert any("chrome.exe" in p or "msedge.exe" in p for p in allowed)


def test_guids_deterministic_and_unique():
    a = ag.build()
    b = ag.build()
    assert a == b, "AppLocker XML not deterministic"
    _, _, rules = _rules(a)
    ids = [r.get("Id") for r in rules]
    assert len(ids) == len(set(ids)), "duplicate rule GUIDs"
    assert all(i.startswith("{") and i.endswith("}") for i in ids)


if __name__ == "__main__":
    test_wellformed_and_collection();        print("ok: well-formed Exe RuleCollection")
    test_default_auditonly_and_seal_enabled()
    print("ok: AuditOnly pre-seal, Enabled at seal")
    test_dropzones_denied();                 print("ok: Downloads/LocalAppData/Temp denied")
    test_approved_and_system_allowed();      print("ok: system + approved browser allowed")
    test_guids_deterministic_and_unique();   print("ok: GUIDs deterministic + unique")
    print("W04 gate: PASS")
