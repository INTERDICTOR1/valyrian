"""
account_split.py — guided account split (installer step 5).

Creates local binderadmin with a vault-bound random password (never displayed),
verifies logon BEFORE any demotion, defers daily demotion to seal, and records
ledger verified only after functional admin check + vault off-machine confirmation.

Run elevated (Admin):
  release\\python\\python.exe installer\\account_split.py --repo-root C:\\Tools\\Valyrian

Manual fallback: docs/DEPLOYMENT.md
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import secrets
import string
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import account_split_logic as asl
import installer_logic as il

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src" / "timelock"))
import timelock as tl


def _rand_password(n: int = 24) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _confirm(phrase: str) -> bool:
    print(f"Type exactly: {phrase}")
    try:
        return input().strip() == phrase.strip()
    except EOFError:
        return False


def _principal_source(username: str) -> str | None:
    ps = (
        f"(Get-LocalUser -Name '{username}' -ErrorAction SilentlyContinue)"
        ".PrincipalSource"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps],
        capture_output=True,
        text=True,
        check=False,
    )
    out = (proc.stdout or "").strip()
    return out or None


def _verify_logon(username: str, password: str, domain: str = ".") -> bool:
    if sys.platform != "win32":
        raise OSError("verify_logon requires Windows")
    advapi32 = ctypes.windll.advapi32
    kernel32 = ctypes.windll.kernel32
    token = wintypes.HANDLE()
    ok = advapi32.LogonUserW(
        username,
        domain,
        password,
        3,  # LOGON32_LOGON_NETWORK
        0,  # LOGON32_PROVIDER_DEFAULT
        ctypes.byref(token),
    )
    if ok:
        kernel32.CloseHandle(token)
        return True
    return False


def _net_user_exists(username: str) -> bool:
    proc = subprocess.run(
        ["net", "user", username],
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0


def _create_local_admin(username: str, password: str) -> None:
    subprocess.run(["net", "user", username, password, "/add"], check=True)
    subprocess.run(
        ["net", "localgroup", "Administrators", username, "/add"],
        check=True,
    )


def _delete_local_user(username: str) -> None:
    subprocess.run(["net", "user", username, "/delete"], check=False)


def _machine_name() -> str:
    return os.environ.get("COMPUTERNAME", "unknown")


def _vault_has_no_plaintext_secret(vault: tl.Vault, secret: str) -> bool:
    blob = json.dumps(vault.__dict__ if hasattr(vault, "__dict__") else vault)
    return secret not in blob


def record_account_split_pass(
    ledger_path: Path,
    *,
    vault_path: Path,
    vault_sha256: str,
    cooling_off_hours: int,
    grind_t: int,
    calib_rate: float,
    microsoft_account_gate: bool,
    daily_username: str,
) -> None:
    il.record_account_split_pass(
        ledger_path,
        vault_path=str(vault_path),
        vault_sha256=vault_sha256,
        cooling_off_hours=cooling_off_hours,
        grind_t=grind_t,
        calib_rate_sq_per_s=calib_rate,
        microsoft_account_gate=microsoft_account_gate,
        daily_username=daily_username,
    )


def run_guided(
    repo_root: Path,
    ledger_path: Path,
    *,
    dry_run: bool = False,
    daily_username: str | None = None,
) -> int:
    state = asl.AccountSplitState()
    daily = daily_username or os.environ.get("USERNAME", "")
    admin = asl.BINDER_ADMIN_NAME

    led = il.InstallLedger(ledger_path)
    ok, probs = asl.account_split_prerequisites(led)
    if not ok:
        print("ACCOUNT SPLIT FAIL: prerequisites:", "; ".join(probs), file=sys.stderr)
        return 1
    state.phase_done("precheck")

    principal = _principal_source(daily) if daily and not dry_run else None
    ms_account = asl.is_microsoft_account(principal)
    if ms_account:
        print("")
        for line in asl.microsoft_account_instructions(daily):
            print(line)
        print("")
        if dry_run:
            print("(dry-run: skipping Microsoft account confirmation prompt)")
        elif not _confirm(asl.MS_ACCOUNT_CONFIRMATION):
            print("ACCOUNT SPLIT ABORTED: Microsoft account gate not confirmed", file=sys.stderr)
            return 1
    state.phase_done("microsoft_account_gate")

    print("")
    print("Plan:")
    for item in asl.account_split_plan(daily_is_microsoft=ms_account):
        print(f"  - [{item['phase']}] {item['action']}")
    print("")
    print(asl.demote_policy_description())
    print("")

    if dry_run:
        print("(dry-run: skipping CREATE BINDERADMIN confirmation)")
    elif not _confirm(asl.CREATE_ADMIN_CONFIRMATION):
        print("ACCOUNT SPLIT ABORTED: create admin not confirmed", file=sys.stderr)
        return 1
    state.phase_done("confirm_create_admin")

    password = _rand_password()
    rate = tl.calibrate(sample=2_000_000)
    hours = asl.cooling_off_hours_from_ledger(led)
    grind_t = tl.t_for_hours(rate, hours)

    vault = tl.setup(
        {"windows_admin_password": password},
        t=grind_t,
        calib_machine=_machine_name(),
        calib_rate=rate,
        target_seconds=hours * 3600,
    )
    if not _vault_has_no_plaintext_secret(vault, password):
        print("ACCOUNT SPLIT FAIL: password leaked into vault blob", file=sys.stderr)
        return 1
    state.phase_done("generate_vault")

    ok, reason = asl.validate_action(asl.SplitAction.CREATE_ADMIN, state)
    if not ok:
        print(f"ACCOUNT SPLIT FAIL: ordering: {reason}", file=sys.stderr)
        return 1

    vault_path = repo_root / "config" / "vault.json"
    admin_created = False

    if dry_run:
        print(f"(dry-run: would create {admin}, verify logon, save {vault_path})")
        state.phase_done("create_admin_account")
        state.phase_done("verify_admin_logon")
        state.phase_done("vault_off_machine_confirm")
        print("ACCOUNT SPLIT PASS (dry-run — ledger NOT updated)")
        return 0

    if _net_user_exists(admin):
        print(f"ACCOUNT SPLIT FAIL: '{admin}' already exists", file=sys.stderr)
        return 1

    try:
        _create_local_admin(admin, password)
        admin_created = True
        state.phase_done("create_admin_account")

        ok, reason = asl.validate_action(asl.SplitAction.VERIFY_LOGON, state)
        if not ok:
            raise RuntimeError(reason or "verify ordering failed")

        if not _verify_logon(admin, password):
            raise RuntimeError(
                f"LogonUser check failed for '{admin}' - password not accepted"
            )
        state.phase_done("verify_admin_logon")

        ok, reason = asl.can_demote_daily(
            admin_logon_verified=state.admin_logon_verified,
            phases_completed=state.completed,
        )
        if not ok:
            raise RuntimeError(f"post-verify safety check failed: {reason}")

        if asl.should_demote_during_account_split(state):
            raise RuntimeError("unexpected demote during account split")

        vault_path.parent.mkdir(parents=True, exist_ok=True)
        vault.save(vault_path)
        vault_sha = hashlib.sha256(vault_path.read_bytes()).hexdigest()

        print("")
        print(f"Vault written: {vault_path}")
        print(f"SHA-256: {vault_sha}")
        print("Copy this file to phone/USB NOW. The password is NOT stored anywhere else.")
        print("")
        if not _confirm(asl.VAULT_COPIED_CONFIRMATION):
            raise RuntimeError("vault off-machine copy not confirmed")

        ok, reason = asl.validate_action(asl.SplitAction.VAULT_COPY_CONFIRM, state)
        if not ok:
            raise RuntimeError(reason or "vault confirm ordering failed")
        state.phase_done("vault_off_machine_confirm")

        record_account_split_pass(
            ledger_path,
            vault_path=vault_path,
            vault_sha256=vault_sha,
            cooling_off_hours=hours,
            grind_t=grind_t,
            calib_rate=rate,
            microsoft_account_gate=ms_account,
            daily_username=daily,
        )
        state.phase_done("complete")
        print("ACCOUNT SPLIT PASS")
        print(f"Ledger updated: {ledger_path} (account_split + vault_off_machine verified)")
        print(asl.demote_policy_description())
        print(il.handoff_next_action("account_split"))
        return 0

    except Exception as exc:
        print(f"ACCOUNT SPLIT FAIL: {exc}", file=sys.stderr)
        if admin_created:
            print(f"Rolling back: deleting '{admin}' (daily account NOT demoted)", file=sys.stderr)
            _delete_local_user(admin)
        if vault_path.exists():
            vault_path.unlink(missing_ok=True)
        return 1
    finally:
        password = ""
        del password


def main() -> int:
    ap = argparse.ArgumentParser(description="Guided account split (step 5)")
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument(
        "--ledger-path",
        type=Path,
        default=Path(il.DEFAULT_LEDGER_PATH),
    )
    ap.add_argument("--daily-username", default="", help="Daily account name (default: USERNAME)")
    ap.add_argument("--dry-run", action="store_true", help="Plan + crypto only; no accounts/ledger")
    args = ap.parse_args()
    return run_guided(
        args.repo_root.resolve(),
        args.ledger_path,
        dry_run=args.dry_run,
        daily_username=args.daily_username or None,
    )


if __name__ == "__main__":
    raise SystemExit(main())
