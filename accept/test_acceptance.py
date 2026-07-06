"""
test_acceptance.py — verification gate for unit X01 (harness self-test).

Pure-stdlib. Proves the harness itself works and that the offline cross-layer
vectors are green (every layer agrees with config/blocklist.txt):
  1. both suites ACC_W and ACC_A produce vectors
  2. every OFFLINE vector passes (layers consistent with the blocklist)
  3. LIVE vectors are reported as pending-live WITH a concrete handoff command
     (the harness never fakes a device result)
  4. every result carries a non-empty evidence hash (ledger-ready)

Run:  python accept/test_acceptance.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import acceptance as acc
import binderconfig as cfg
import build_blocklist as bb


def _ensure_enforced_from_local():
    enforced = cfg.DEFAULT_CONFIG_DIR / "blocklist_enforced.txt"
    if not enforced.exists():
        bb.build_enforced_from_local(cfg.REPO_ROOT)


def test_both_suites_present():
    _ensure_enforced_from_local()
    results = acc.run()
    suites = {r.suite for r in results}
    assert {"ACC_W", "ACC_A"} <= suites


def test_offline_vectors_pass():
    _ensure_enforced_from_local()
    results = acc.run()
    offline = [r for r in results if r.kind == "offline"]
    assert offline, "no offline vectors registered"
    bad = [r.id for r in offline if r.status != "pass"]
    assert not bad, f"offline vectors not green: {bad}"


def test_live_vectors_have_handoff():
    results = acc.run()
    live = [r for r in results if r.kind == "live"]
    assert live, "no live vectors registered"
    for r in live:
        assert r.status == "pending-live"
        assert r.command.strip(), f"live vector {r.id} has no handoff command"


def test_evidence_hashes_present():
    for r in acc.run():
        assert len(r.evidence_hash) == 16


if __name__ == "__main__":
    test_both_suites_present();      print("ok: ACC_W + ACC_A suites present")
    test_offline_vectors_pass();     print("ok: all offline cross-layer vectors green")
    test_live_vectors_have_handoff();print("ok: live vectors pending-live with handoff cmd")
    test_evidence_hashes_present();  print("ok: every result has an evidence hash")
    print("X01 harness gate: PASS")
