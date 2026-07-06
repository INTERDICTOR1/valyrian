"""
test_provision.py — verification gate for unit AD03 (script-invariant half).

Pure-stdlib. The provisioning script's correctness is mostly an ORDERING property
we can statically verify without a phone (the device run is the handed-off gate):
  1. set-device-owner happens before any policy application
  2. APPLY_EARLY happens before APPLY_DEBUG_LOCKDOWN
  3. APPLY_DEBUG_LOCKDOWN is the LAST policy action in the script (closes ADB)
  4. there is a human confirmation gate before the debugging lockdown
  5. the script references the shared blocklist (single source of truth)

Run:  python android/test_provision.py
"""

import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "provision.sh"


def _text() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def _pos(needle: str, text: str) -> int:
    i = text.find(needle)
    assert i != -1, f"missing in provision.sh: {needle}"
    return i


def test_set_device_owner_before_policy():
    t = _text()
    assert _pos("set-device-owner", t) < _pos("APPLY_EARLY", t)


def test_early_before_debug_lockdown():
    t = _text()
    assert _pos("APPLY_EARLY", t) < _pos("APPLY_DEBUG_LOCKDOWN", t)


def test_debug_lockdown_is_last_policy_action():
    t = _text()
    last_early = t.rfind("APPLY_EARLY")
    last_lock = t.rfind("APPLY_DEBUG_LOCKDOWN")
    last_setowner = t.rfind("set-device-owner")
    assert last_lock == max(last_early, last_lock, last_setowner), \
        "DISALLOW_DEBUGGING_FEATURES must be the final policy step"


def test_human_gate_before_lockdown():
    t = _text()
    # compare against the ACTUAL final lockdown action (rfind), not the comment.
    assert _pos("read -r -p", t) < t.rfind("APPLY_DEBUG_LOCKDOWN"), \
        "must pause for human confirmation before closing ADB"


def test_uses_shared_blocklist():
    assert "config/blocklist.txt" in _text()


if __name__ == "__main__":
    test_set_device_owner_before_policy(); print("ok: set-device-owner before policy apply")
    test_early_before_debug_lockdown();    print("ok: APPLY_EARLY before APPLY_DEBUG_LOCKDOWN")
    test_debug_lockdown_is_last_policy_action(); print("ok: debugging lockdown is the LAST step")
    test_human_gate_before_lockdown();     print("ok: human confirmation gate before lockdown")
    test_uses_shared_blocklist();          print("ok: references shared config/blocklist.txt")
    print("AD03 invariant gate: PASS")
