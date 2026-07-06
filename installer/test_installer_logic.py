"""
test_installer_logic.py — offline gate for installer pure logic.

Run: python installer/test_installer_logic.py
"""

from __future__ import annotations

import json
import hashlib
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import installer_logic as il


def test_step_order_and_ledger():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        led = il.InstallLedger(path)
        assert led.next_step() == "preflight"
        led.append("preflight", "verified")
        assert led.next_step() == "blocking_source"
        ok, _ = il.can_start_step(led, "blocking_source")
        assert ok
        ok, msg = il.can_start_step(led, "timelock_calibrate")
        assert not ok and "blocking_source" in msg


def test_seal_blockers():
    with tempfile.TemporaryDirectory() as tmp:
        led = il.InstallLedger(Path(tmp) / "ledger.json")
        for step in il.STEPS:
            if step == "seal":
                break
            if step in il.SEAL_REQUIRES:
                continue
            if step in ("recovery_test", "account_split", "seal"):
                continue
            led.append(step, "verified")
        blockers = led.seal_blockers()
        assert any("recovery_test" in b for b in blockers)
        assert any("reboot_survival" in b for b in blockers)
        assert any("vault_off_machine" in b for b in blockers)


def test_warden_paths_invariant():
    good = {
        "mode": "observe",
        "heal_interval_seconds": 15,
        "data_dir": r"C:\ProgramData\binder",
        "spec_path": r"C:\ProgramData\binder\wfp_spec.txt",
        "browser_policy_reg": r"C:\ProgramData\binder\browser_policy.reg",
        "firefox_policy_reg": r"C:\ProgramData\binder\firefox_policy.reg",
        "hosts_block": r"C:\ProgramData\binder\hosts.binder",
        "log_path": r"C:\ProgramData\binder\warden.log",
        "seal_marker": r"C:\ProgramData\binder\SEALED",
    }
    ok, probs = il.warden_paths_use_install_dir(good)
    assert ok and not probs

    bad_repo = dict(good)
    bad_repo["spec_path"] = r"E:\other\repo\scratch\wfp_spec.txt"
    ok, probs = il.warden_paths_use_install_dir(bad_repo)
    assert not ok and any("spec_path" in p for p in probs)

    bad_users = dict(good)
    bad_users["log_path"] = r"C:\Users\Public\warden.log"
    ok, probs = il.warden_paths_use_install_dir(bad_users)
    assert not ok and any("log_path" in p for p in probs)


def test_path_under_install_dir():
    install = r"C:\ProgramData\binder"
    ok, _ = il.path_under_install_dir(r"C:\ProgramData\binder\warden.log", install)
    assert ok
    ok, reason = il.path_under_install_dir(r"D:\repo\warden.log", install)
    assert not ok and "outside" in reason
    ok, reason = il.path_under_install_dir("relative/path", install)
    assert not ok and "absolute" in reason


def test_typed_confirmation():
    phrase = il.seal_confirmation_phrase()
    assert il.typed_confirmation_valid(phrase, phrase)
    assert not il.typed_confirmation_valid(phrase, "yes")


def test_sha256sums_parse():
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "SHA256SUMS.txt"
        digest = "a" * 64
        p.write_text(f"# comment\n{digest}  binder_wfp.exe\n", encoding="utf-8")
        m = il.parse_sha256sums(p)
        assert m.get("binder_wfp.exe") == digest, repr(m)


def test_ledger_hash_chain():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        led = il.InstallLedger(path)
        led.append("preflight", "verified", note="ok")
        ok, probs = led.chain_valid()
        assert ok and not probs
        data = json.loads(path.read_text(encoding="utf-8"))
        ev0 = data["events"][0]
        assert ev0["prev_hash"] == "genesis"
        assert len(ev0["event_hash"]) == 64


def test_tampered_chain_blocks_seal():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        led = il.InstallLedger(path)
        led.append("preflight", "verified")
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["events"][0]["status"] = "verified-forged"
        path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        led2 = il.InstallLedger(path)
        ok, probs = led2.chain_valid()
        assert not ok and any("tampered" in p for p in probs)
        blockers = led2.seal_blockers()
        assert any("HASH CHAIN INVALID" in b for b in blockers)


def test_recovery_test_verified_only_from_recovery_script():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        led = il.InstallLedger(path)
        for step in ("preflight", "blocking_source", "timelock_calibrate"):
            led.append(step, "verified")
        try:
            led.append("recovery_test", "verified")
            assert False, "installer must not write recovery_test verified"
        except PermissionError:
            pass
        il.record_recovery_test_pass(
            path, grind_t=500, calib_rate_sq_per_s=1000.0,
            target_seconds=5, test_admin="bindertestadmin",
        )
        led3 = il.InstallLedger(path)
        assert il.recovery_test_verified(led3.events)
        assert led3.is_verified("recovery_test")
        assert led3.next_step() == "account_split"


def test_fake_recovery_verified_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        led = il.InstallLedger(path)
        led.append("preflight", "verified")
        # Forge verified without going through record_recovery_test_pass
        prev = led.events[-1].event_hash
        fake = il.LedgerEvent(
            step="recovery_test", status="verified", ts=il.utc_now(),
            note="forged", writer="Install-Valyrian.ps1", prev_hash=prev, event_hash="",
        )
        fake.event_hash = il.compute_event_hash(fake)
        led.events.append(fake)
        led._flush()
        led2 = il.InstallLedger(path)
        assert not il.recovery_test_verified(led2.events)
        assert any("recovery_test" in b for b in led2.seal_blockers())


def test_ledger_persistence():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        il.InstallLedger(path).append("preflight", "verified", note="ok")
        reloaded = il.InstallLedger(path)
        assert reloaded.is_verified("preflight")
        ok, _ = reloaded.chain_valid()
        assert ok


def _build_seal_ready_ledger(path: Path) -> None:
    """Populate a ledger with all pre-seal steps verified (proper writers where required)."""
    for step in il.STEPS:
        if step == "seal":
            break
        if step == "recovery_test":
            il.record_recovery_test_pass(
                path, grind_t=500, calib_rate_sq_per_s=1000.0,
                target_seconds=5, test_admin="bindertestadmin",
            )
        elif step == "account_split":
            il.record_account_split_pass(
                path,
                vault_path="config/vault.json",
                vault_sha256="a" * 64,
                cooling_off_hours=48,
                grind_t=100,
                calib_rate_sq_per_s=1000.0,
                microsoft_account_gate=False,
                daily_username="dailyuser",
            )
        elif step == "vault_off_machine":
            continue
        else:
            il.InstallLedger(path).append(step, "verified")


def _write_sealed_marker(install_dir: Path) -> Path:
    install_dir.mkdir(parents=True, exist_ok=True)
    marker = install_dir / "SEALED"
    marker.write_text("sealed\n", encoding="utf-8")
    (install_dir / "warden.json").write_text(
        json.dumps({"seal_marker": str(marker)}),
        encoding="utf-8",
    )
    return marker


def test_sealed_ledger_startup_no_next_step():
    """Ledger with seal/verified + SEALED marker: terminal state, not preflight."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        ledger_path = tmp_path / "ledger.json"
        install_dir = tmp_path / "binder"
        _build_seal_ready_ledger(ledger_path)
        il.record_seal_pass(
            ledger_path,
            install_dir=str(install_dir),
            warden_enforce_verified=True,
            daily_demoted=True,
            daily_username="dailyuser",
        )
        _write_sealed_marker(install_dir)
        led = il.InstallLedger(ledger_path)
        assert led.next_step() is None
        status = il.evaluate_installer_startup(ledger_path, str(install_dir))
        assert status["fully_sealed"] is True
        assert status["next"] is None
        assert status["next"] != "preflight"
        assert "already sealed and enforcing" in status["startup_message"]
        assert "time-lock override" in status["startup_message"]
        assert "docs/SAFETY.md" in status["startup_message"]


def test_seal_verified_without_marker_not_fully_sealed():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        ledger_path = tmp_path / "ledger.json"
        install_dir = tmp_path / "binder"
        _build_seal_ready_ledger(ledger_path)
        il.record_seal_pass(
            ledger_path,
            install_dir=str(install_dir),
            warden_enforce_verified=True,
            daily_demoted=True,
            daily_username="dailyuser",
        )
        status = il.evaluate_installer_startup(ledger_path, str(install_dir))
        assert status["seal_ledger_verified"] is True
        assert status["fully_sealed"] is False
        assert status["next"] is None


def test_evaluate_seal_precheck_ready():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        _build_seal_ready_ledger(path)
        result = il.evaluate_seal_precheck(path)
        assert result["ok"] is True
        assert result["chain_ok"] is True
        assert result["blockers"] == []
        assert result["error_kind"] is None


def test_evaluate_seal_precheck_tampered_chain():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        il.InstallLedger(path).append("preflight", "verified")
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["events"][0]["status"] = "verified-forged"
        path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        result = il.evaluate_seal_precheck(path)
        assert result["ok"] is False
        assert result["chain_ok"] is False
        assert result["error_kind"] is None
        assert any("tampered" in e for e in result["chain_err"])


def test_evaluate_seal_precheck_code_error_not_tamper():
    from unittest import mock

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        il.InstallLedger(path).append("preflight", "verified")
        with mock.patch.object(
            il.InstallLedger, "seal_blockers", side_effect=AttributeError("bogus")
        ):
            result = il.evaluate_seal_precheck(path)
        assert result["ok"] is False
        assert result["chain_ok"] is None
        assert result["error_kind"] == "precheck_error"
        assert "AttributeError" in result["error"]


def test_evaluate_seal_precheck_missing_seal_requires():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ledger.json"
        il.InstallLedger(path).append("preflight", "verified")
        result = il.evaluate_seal_precheck(path)
        assert result["chain_ok"] is True
        assert result["ok"] is False
        assert any("recovery_test" in b for b in result["blockers"])
        assert any("reboot_survival" in b for b in result["blockers"])
        assert any("vault_off_machine" in b for b in result["blockers"])


def test_release_blocklists_verify_and_stage():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        release = root / "release"
        (release / "config").mkdir(parents=True)
        names = ("blocklist.txt", "blocklist_enforced.txt", "blocklist.lock.json", "doh_permitted.txt")
        digests = {}
        for name in names:
            data = f"test-{name}\n".encode("utf-8")
            (release / "config" / name).write_bytes(data)
            digests[f"config/{name}"] = hashlib.sha256(data).hexdigest()
        sums = "\n".join(f"{d}  {n}" for n, d in digests.items()) + "\n"
        (release / "SHA256SUMS.txt").write_text(sums, encoding="utf-8")

        ok, probs = il.verify_release_blocklists(release)
        assert ok, probs

        install = root / "ProgramData" / "binder"
        ok, probs = il.stage_prebuilt_blocklists(release, install, repo_root=root)
        assert ok, probs
        for name in names:
            assert (root / "config" / name).read_bytes() == (release / "config" / name).read_bytes()
            assert (install / "config" / name).read_bytes() == (release / "config" / name).read_bytes()


def test_release_blocklist_hash_mismatch():
    with tempfile.TemporaryDirectory() as tmp:
        release = Path(tmp) / "release"
        (release / "config").mkdir(parents=True)
        (release / "config" / "blocklist.txt").write_text("x\n", encoding="utf-8")
        (release / "SHA256SUMS.txt").write_text(
            f"{'a' * 64}  config/blocklist.txt\n", encoding="utf-8")
        ok, probs = il.verify_release_blocklists(release)
        assert not ok and any("blocklist.txt" in p for p in probs)


def test_handoff_next_action():
    msg = il.handoff_next_action("recovery_test")
    assert "Recovery test passed" in msg
    assert "Install-Valyrian.ps1" in msg
    msg2 = il.handoff_next_action("account_split")
    assert "Account split passed" in msg2
    assert "Install-Valyrian.ps1" in msg2


def test_verify_release_pack():
    release = Path(__file__).resolve().parents[1] / "release"
    if not (release / "python" / "python.exe").exists():
        print("skip: release/python not built")
        return
    ok, probs = il.verify_binaries(release, repo_root=release.parent)
    assert ok, probs


if __name__ == "__main__":
    test_step_order_and_ledger();              print("ok: step order + ledger")
    test_seal_blockers();                    print("ok: seal prerequisites")
    test_warden_paths_invariant();           print("ok: warden path invariant")
    test_path_under_install_dir();           print("ok: path_under_install_dir")
    test_typed_confirmation();               print("ok: typed confirmation")
    test_sha256sums_parse();                 print("ok: SHA256SUMS parse")
    test_ledger_hash_chain();                print("ok: ledger hash chain")
    test_tampered_chain_blocks_seal();       print("ok: tampered chain blocks seal")
    test_recovery_test_verified_only_from_recovery_script()
    print("ok: recovery_test verified only from recovery_test.py")
    test_fake_recovery_verified_rejected();  print("ok: forged recovery verified rejected")
    test_ledger_persistence();               print("ok: ledger persistence")
    test_sealed_ledger_startup_no_next_step(); print("ok: sealed ledger terminal startup")
    test_seal_verified_without_marker_not_fully_sealed()
    print("ok: seal verified without marker not fully sealed")
    test_evaluate_seal_precheck_ready();     print("ok: seal precheck ready ledger")
    test_evaluate_seal_precheck_tampered_chain(); print("ok: seal precheck tampered chain")
    test_evaluate_seal_precheck_code_error_not_tamper()
    print("ok: seal precheck code error not tamper")
    test_evaluate_seal_precheck_missing_seal_requires(); print("ok: seal precheck SEAL_REQUIRES")
    test_handoff_next_action();                 print("ok: handoff next-action messages")
    test_release_blocklists_verify_and_stage(); print("ok: prebuilt blocklist verify + stage")
    test_release_blocklist_hash_mismatch();  print("ok: blocklist hash mismatch detected")
    test_verify_release_pack();              print("ok: verify release pack (embedded python)")
    print("installer logic gate: PASS")
