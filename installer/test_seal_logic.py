"""
test_seal_logic.py — offline gate for guided seal logic.

Run: python installer/test_seal_logic.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import installer_logic as il
import seal_logic as sl

# Reuse ledger builder from installer tests
from test_installer_logic import _build_seal_ready_ledger


def test_demote_blocked_before_enforce_verified():
    state = sl.SealState()
    state.phase_done("set_enforce_mode")
    state.phase_done("write_seal_marker")
    state.phase_done("restart_warden")
    ok, reason = sl.can_demote_daily(
        enforce_verified=False,
        phases_completed=state.completed,
    )
    assert not ok and reason and "not verified" in reason

    ok, reason = sl.validate_seal_action(sl.SealAction.DEMOTE_DAILY, state)
    assert not ok


def test_demote_allowed_after_enforce_verified():
    state = sl.SealState()
    state.phase_done("verify_enforce_running")
    state.enforce_verified = True
    ok, reason = sl.can_demote_daily(
        enforce_verified=True,
        phases_completed=state.completed,
    )
    assert ok and reason is None


def test_seal_action_ordering_enforce_before_demote():
    state = sl.SealState()
    ok, _ = sl.validate_seal_action(sl.SealAction.WRITE_MARKER, state)
    assert not ok
    state.phase_done("set_enforce_mode")
    ok, _ = sl.validate_seal_action(sl.SealAction.WRITE_MARKER, state)
    assert ok
    state.phase_done("write_seal_marker")
    state.phase_done("restart_warden")
    ok, reason = sl.validate_seal_action(sl.SealAction.VERIFY_ENFORCE, state)
    assert ok, reason
    state.phase_done("verify_enforce_running")
    state.enforce_verified = True
    ok, _ = sl.validate_seal_action(sl.SealAction.DEMOTE_DAILY, state)
    assert ok


def test_log_indicates_enforce():
    assert sl.log_indicates_enforce("2026-01-01 warden started (ENFORCE)\n")
    assert sl.log_indicates_enforce("[enforce] WFP intact\n")
    assert not sl.log_indicates_enforce("warden started (OBSERVE / dry-run)\n")


def test_service_start_1056_when_running_is_success():
    """Guardian mutual-respawn can leave warden RUNNING before sc.exe start."""
    assert sl.service_start_acceptable(0, running=True)
    assert sl.service_start_acceptable(
        sl.SC_ERROR_SERVICE_ALREADY_RUNNING, running=True
    )
    assert not sl.service_start_acceptable(
        sl.SC_ERROR_SERVICE_ALREADY_RUNNING, running=False
    )
    assert not sl.service_start_acceptable(1060, running=True)


def test_installer_cannot_forge_seal_verified():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        il.InstallLedger(path).append("preflight", "verified")
        try:
            il.InstallLedger(path).append("seal", "verified")
            assert False, "installer must not write seal verified"
        except PermissionError:
            pass


def test_record_seal_pass_authorized_writer():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        _build_seal_ready_ledger(path)
        il.record_seal_pass(
            path,
            install_dir=r"C:\ProgramData\binder",
            warden_enforce_verified=True,
            daily_demoted=True,
            daily_username="dailyuser",
            log_snippet="warden started (ENFORCE)",
        )
        led = il.InstallLedger(path)
        assert il.seal_verified(led.events)
        assert led.next_step() is None
        pre = il.evaluate_seal_precheck(path)
        assert pre["blockers"] and any("already sealed" in b for b in pre["blockers"])


if __name__ == "__main__":
    test_demote_blocked_before_enforce_verified()
    print("ok: demote blocked before enforce verified")
    test_demote_allowed_after_enforce_verified()
    print("ok: demote allowed after enforce verified")
    test_seal_action_ordering_enforce_before_demote()
    print("ok: enforce before demote ordering")
    test_log_indicates_enforce()
    print("ok: log indicates enforce")
    test_service_start_1056_when_running_is_success()
    print("ok: sc start 1056 accepted when service running")
    test_installer_cannot_forge_seal_verified()
    print("ok: forged seal verified blocked")
    test_record_seal_pass_authorized_writer()
    print("ok: record_seal_pass authorized path")
    print("seal logic gate: PASS")
