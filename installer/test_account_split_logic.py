"""
test_account_split_logic.py — offline gate for guided account split logic.

Run: python installer/test_account_split_logic.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import account_split_logic as asl
import installer_logic as il


def test_microsoft_account_detection():
    assert asl.is_microsoft_account("MicrosoftAccount")
    assert asl.is_microsoft_account("AzureAd")
    assert not asl.is_microsoft_account("Local")
    assert not asl.is_microsoft_account(None)


def test_never_demote_before_admin_verified():
    state = asl.AccountSplitState()
    state.phase_done("create_admin_account")
    ok, reason = asl.can_demote_daily(
        admin_logon_verified=False,
        phases_completed=state.completed,
    )
    assert not ok and reason and "logon not verified" in reason

    ok, reason = asl.validate_action(
        asl.SplitAction.DEMOTE_DAILY,
        state,
        demotion_requested=True,
    )
    assert not ok


def test_demote_allowed_only_after_verify_phase():
    state = asl.AccountSplitState()
    state.phase_done("create_admin_account")
    state.phase_done("verify_admin_logon")
    state.admin_logon_verified = True
    ok, _ = asl.can_demote_daily(
        admin_logon_verified=True,
        phases_completed=state.completed,
    )
    assert ok


def test_demote_deferred_to_seal_even_when_safe():
    state = asl.AccountSplitState()
    state.phase_done("create_admin_account")
    state.phase_done("verify_admin_logon")
    state.admin_logon_verified = True
    assert not asl.should_demote_during_account_split(state)
    ok, reason = asl.validate_action(asl.SplitAction.DEMOTE_DAILY, state)
    assert not ok and reason and "defer_to_seal" in reason


def test_create_admin_requires_vault():
    state = asl.AccountSplitState()
    ok, reason = asl.validate_action(asl.SplitAction.CREATE_ADMIN, state)
    assert not ok and "generate_vault" in (reason or "")


def test_verify_requires_create():
    state = asl.AccountSplitState()
    state.phase_done("generate_vault")
    state.vault_saved = True
    ok, reason = asl.validate_action(asl.SplitAction.VERIFY_LOGON, state)
    assert not ok and "create_admin_account" in (reason or "")


def test_vault_copy_requires_verified_logon():
    state = asl.AccountSplitState()
    state.phase_done("generate_vault")
    state.vault_saved = True
    ok, reason = asl.validate_action(asl.SplitAction.VAULT_COPY_CONFIRM, state)
    assert not ok and "verify_admin_logon" in (reason or "")


def test_prerequisites_require_recovery_and_calibrate():
    with tempfile.TemporaryDirectory() as tmp:
        led = il.InstallLedger(Path(tmp) / "ledger.json")
        ok, probs = asl.account_split_prerequisites(led)
        assert not ok and any("recovery_test" in p for p in probs)
        led.append("preflight", "verified")
        led.append("blocking_source", "verified")
        il.record_recovery_test_pass(
            Path(tmp) / "ledger.json",
            grind_t=500,
            calib_rate_sq_per_s=1000.0,
            target_seconds=5,
            test_admin="bindertestadmin",
        )
        led = il.InstallLedger(Path(tmp) / "ledger.json")
        ok, probs = asl.account_split_prerequisites(led)
        assert not ok and any("timelock_calibrate" in p for p in probs)


def test_cooling_off_hours_from_ledger():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        led = il.InstallLedger(path)
        led.append("timelock_calibrate", "verified", note="hours=72")
        assert asl.cooling_off_hours_from_ledger(led) == 72


def test_installer_cannot_forge_account_split_verified():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        led = il.InstallLedger(path)
        led.append("preflight", "verified")
        try:
            led.append("account_split", "verified")
            assert False, "installer must not write account_split verified"
        except PermissionError:
            pass


if __name__ == "__main__":
    test_microsoft_account_detection();           print("ok: microsoft account detection")
    test_never_demote_before_admin_verified();  print("ok: never demote before admin verified")
    test_demote_allowed_only_after_verify_phase(); print("ok: demote gate after verify phase")
    test_demote_deferred_to_seal_even_when_safe(); print("ok: demote deferred to seal")
    test_create_admin_requires_vault();           print("ok: create admin requires vault")
    test_verify_requires_create();                print("ok: verify requires create")
    test_vault_copy_requires_verified_logon();    print("ok: vault copy requires logon verify")
    test_prerequisites_require_recovery_and_calibrate(); print("ok: prerequisites")
    test_cooling_off_hours_from_ledger();         print("ok: cooling-off hours from ledger")
    test_installer_cannot_forge_account_split_verified(); print("ok: forged account_split blocked")
    print("account_split logic gate: PASS")
