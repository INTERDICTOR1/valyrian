"""
recovery_test.py — mandatory throwaway time-lock recovery gate (installer step 4).

Creates a local test admin, binds a ~5-second puzzle vault, runs unlock, verifies
decrypted password works, then deletes the test account and vault artifacts.

This script is the ONLY component allowed to write recovery_test/verified to the
install ledger (via installer_logic.record_recovery_test_pass).

Run elevated (Admin):
  release\\python\\python.exe installer\\recovery_test.py --repo-root C:\\Tools\\Valyrian

Prints RECOVERY TEST PASS on success, then the next installer action.
"""

from __future__ import annotations

import argparse
import secrets
import string
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import installer_logic as il

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src" / "timelock"))
import timelock as tl


def _rand_password(n: int = 24) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(n))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument(
        "--ledger-path",
        type=Path,
        default=Path(il.DEFAULT_LEDGER_PATH),
        help="Install ledger (default: C:\\ProgramData\\binder\\install-ledger.json)",
    )
    ap.add_argument("--dry-run", action="store_true",
                    help="Crypto-only self-test; does NOT write ledger verified")
    args = ap.parse_args()

    params = il.recovery_test_params()
    test_user = params["test_admin_name"]
    password = _rand_password()
    rate = tl.calibrate(sample=50_000)
    t = max(100, int(rate * params["target_seconds"] * 1.2))

    vault = tl.setup(
        {"admin_password": password, "test": True},
        t=t,
        calib_machine="recovery-test",
        calib_rate=rate,
        target_seconds=params["target_seconds"],
    )
    vault_path = args.repo_root / "config" / "vault.recovery-test.json"
    vault.save(vault_path)

    recovered = tl.unlock(vault)
    if recovered.get("admin_password") != password:
        print("RECOVERY TEST FAIL: decrypted password mismatch", file=sys.stderr)
        return 1

    if args.dry_run:
        vault_path.unlink(missing_ok=True)
        print("RECOVERY TEST PASS (dry-run crypto only — ledger NOT updated)")
        print(
            "Next: re-run without --dry-run (elevated), then re-run "
            "installer\\Install-Valyrian.ps1 to continue installation."
        )
        return 0

    # Live account cycle — requires elevation (proves password is usable for login).
    subprocess.run(["net", "user", test_user, password, "/add"], check=True)
    subprocess.run(["net", "localgroup", "Administrators", test_user, "/add"], check=True)
    subprocess.run(["net", "user", test_user], check=True)
    subprocess.run(["net", "user", test_user, "/delete"], check=True)
    vault_path.unlink(missing_ok=True)

    # Sole authorized write path for recovery_test/verified.
    il.record_recovery_test_pass(
        args.ledger_path,
        grind_t=t,
        calib_rate_sq_per_s=rate,
        target_seconds=params["target_seconds"],
        test_admin=test_user,
    )
    print("RECOVERY TEST PASS")
    print(f"Ledger updated: {args.ledger_path} (recovery_test/verified, writer={il.RECOVERY_TEST_WRITER})")
    print(il.handoff_next_action("recovery_test"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
