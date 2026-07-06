"""
test_heal_logic.py — verification gate for unit W06 (logic half).

Pure-stdlib. Proves:
  1. intact layers -> "ok"
  2. drift while OBSERVE -> "observe-log" (never changes the machine pre-seal)
  3. drift while ENFORCE -> "reapply"
  4. decide_heal covers exactly the configured layers
  5. backoff grows with consecutive failures and is capped (anti-thrash)
  6. watchdog respawns a dead peer, no-ops on a live one

Run:  python windows/warden/test_heal_logic.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import heal_logic as hl


def test_intact_ok():
    assert hl.decide_layer(True, enforce=True) == "ok"
    assert hl.decide_layer(True, enforce=False) == "ok"


def test_observe_never_changes_machine():
    assert hl.decide_layer(False, enforce=False) == "observe-log"


def test_enforce_reapplies():
    assert hl.decide_layer(False, enforce=True) == "reapply"


def test_decide_heal_covers_layers():
    states = {l: True for l in hl.LAYERS}
    states["wfp"] = False
    out = hl.decide_heal(states, enforce=True)
    assert set(out) == set(hl.LAYERS)
    assert out["wfp"] == "reapply"
    assert out["hosts"] == "ok"


def test_backoff_grows_and_caps():
    assert hl.backoff_seconds(0) == 15
    assert hl.backoff_seconds(1) == 30
    assert hl.backoff_seconds(2) == 60
    assert hl.backoff_seconds(100) == 900  # capped
    # monotonic non-decreasing
    seq = [hl.backoff_seconds(i) for i in range(0, 12)]
    assert seq == sorted(seq)


def test_watchdog_pairing():
    assert hl.watchdog_action(peer_alive=False) == "respawn-peer"
    assert hl.watchdog_action(peer_alive=True) == "ok"


if __name__ == "__main__":
    test_intact_ok();                     print("ok: intact layers -> ok")
    test_observe_never_changes_machine(); print("ok: observe drift -> log only (no machine change)")
    test_enforce_reapplies();             print("ok: enforce drift -> reapply")
    test_decide_heal_covers_layers();     print("ok: decide_heal covers all layers")
    test_backoff_grows_and_caps();        print("ok: backoff grows + caps (anti-thrash)")
    test_watchdog_pairing();              print("ok: watchdog respawns dead peer only")
    print("W06 logic gate: PASS")
