"""
seal.py — guided seal (installer step 13).

After typed confirmation: enforce warden.json, write SEALED marker, restart
binderwarden, verify enforce mode in the log, demote daily account LAST,
append seal/verified to the ledger hash chain.

Run elevated (Admin):
  release\\python\\python.exe installer\\seal.py --repo-root C:\\Tools\\Valyrian

Manual fallback: docs/DEPLOYMENT.md
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import installer_logic as il
import seal_logic as sl

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src" / "warden"))
import warden_config as wc


def _service_running(name: str) -> bool:
    return _service_state(name) in (2, 4)  # START_PENDING, RUNNING


def _service_state(name: str) -> int | None:
    """Return SCM state code (1=STOPPED, 4=RUNNING) or None if query failed."""
    proc = subprocess.run(
        ["sc.exe", "query", name],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    for line in (proc.stdout or "").splitlines():
        if "STATE" not in line:
            continue
        parts = line.split()
        for token in parts:
            if token.isdigit():
                return int(token)
    return None


def _wait_service_stopped(name: str, *, timeout_s: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        state = _service_state(name)
        if state == 1:
            return True
        time.sleep(0.5)
    return False


def _sc_start(name: str) -> int:
    proc = subprocess.run(
        ["sc.exe", "start", name],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode


def _restart_warden_for_seal() -> None:
    """Cycle binderwarden so it reloads warden.json (read only at service startup).

    Warden.cpp loads config once in ServiceMain; mode/seal changes require a
    process restart. binderguardian respawns the warden every ~5s when down, so
    stop guardian first, wait for warden STOPPED, then start warden. Exit 1056
    on start is success when the service is already RUNNING (guardian or prior
    start beat us to it).
    """
    guardian_was_running = _service_running(sl.GUARDIAN_SERVICE_NAME)

    if guardian_was_running:
        subprocess.run(
            ["sc.exe", "stop", sl.GUARDIAN_SERVICE_NAME],
            capture_output=True,
            check=False,
        )
        if not _wait_service_stopped(sl.GUARDIAN_SERVICE_NAME, timeout_s=15.0):
            raise RuntimeError(
                f"{sl.GUARDIAN_SERVICE_NAME} did not reach STOPPED "
                "(cannot restart warden cleanly)"
            )

    subprocess.run(
        ["sc.exe", "stop", sl.WARDEN_SERVICE_NAME],
        capture_output=True,
        check=False,
    )
    if not _wait_service_stopped(sl.WARDEN_SERVICE_NAME, timeout_s=30.0):
        raise RuntimeError(
            f"{sl.WARDEN_SERVICE_NAME} did not reach STOPPED after stop"
        )

    rc = _sc_start(sl.WARDEN_SERVICE_NAME)
    time.sleep(1)
    if not sl.service_start_acceptable(
        rc, running=_service_running(sl.WARDEN_SERVICE_NAME)
    ):
        raise RuntimeError(
            f"sc.exe start {sl.WARDEN_SERVICE_NAME} failed (rc={rc})"
        )

    if guardian_was_running:
        grc = _sc_start(sl.GUARDIAN_SERVICE_NAME)
        time.sleep(1)
        if not sl.service_start_acceptable(
            grc, running=_service_running(sl.GUARDIAN_SERVICE_NAME)
        ):
            raise RuntimeError(
                f"sc.exe start {sl.GUARDIAN_SERVICE_NAME} failed (rc={grc})"
            )


def _wait_for_enforce_log(log_path: Path, *, timeout_s: float = 25.0) -> str:
    """Poll warden.log until enforce startup or [enforce] heal lines appear."""
    deadline = time.monotonic() + timeout_s
    last = ""
    while time.monotonic() < deadline:
        last = _read_log_tail(log_path)
        if sl.log_indicates_enforce(last):
            return last
        time.sleep(1)
    raise RuntimeError(
        f"warden.log missing enforce startup/messages after {timeout_s:.0f}s: "
        f"{log_path}"
    )


def _read_log_tail(path: Path, max_bytes: int = 65536) -> str:
    if not path.is_file():
        return ""
    data = path.read_bytes()
    if len(data) > max_bytes:
        data = data[-max_bytes:]
    return data.decode("utf-8", errors="replace")


def _demote_daily_user(username: str) -> None:
    ps = (
        f"$m = Get-LocalGroupMember -Group 'Administrators' -Member '{username}' "
        f"-ErrorAction SilentlyContinue; "
        f"if ($m) {{ Remove-LocalGroupMember -Group 'Administrators' -Member '{username}' }}"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps],
        check=True,
        capture_output=True,
        text=True,
    )


def _set_enforce_mode(warden_json: Path) -> dict:
    cfg = wc.load(warden_json)
    cfg["mode"] = "enforce"
    wc.validate(cfg)
    warden_json.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return cfg


def _write_seal_marker(cfg: dict) -> Path:
    marker = Path(cfg["seal_marker"])
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("sealed\n", encoding="utf-8")
    return marker


def run_guided(
    *,
    install_dir: Path,
    ledger_path: Path,
    dry_run: bool = False,
) -> int:
    state = sl.SealState()
    install_dir = Path(install_dir)
    warden_json = install_dir / "warden.json"

    pre = il.evaluate_seal_precheck(ledger_path)
    if pre.get("error_kind") == "precheck_error":
        print(f"SEAL FAIL: precheck error: {pre.get('error')}", file=sys.stderr)
        return 1
    if not pre.get("chain_ok"):
        print("SEAL FAIL: ledger hash chain invalid", file=sys.stderr)
        return 1
    if pre.get("blockers"):
        print("SEAL FAIL: " + "; ".join(pre["blockers"]), file=sys.stderr)
        return 1
    state.phase_done("precheck")

    if not warden_json.is_file():
        print(f"SEAL FAIL: missing {warden_json}", file=sys.stderr)
        return 1

    led = il.InstallLedger(ledger_path)
    daily = sl.daily_username_from_ledger(led) or os.environ.get("USERNAME", "")
    skip_demote, skip_reason = sl.should_skip_demote(daily)

    print("Guided seal plan:")
    for item in sl.seal_action_plan():
        print(f"  - [{item['phase']}] {item['action']}")
    print("")

    cfg: dict | None = None
    log_path: Path | None = None

    try:
        ok, reason = sl.validate_seal_action(sl.SealAction.SET_ENFORCE, state)
        if not ok:
            raise RuntimeError(reason or "set_enforce ordering failed")

        if dry_run:
            print(f"(dry-run: would set enforce in {warden_json})")
        else:
            cfg = _set_enforce_mode(warden_json)
        state.phase_done("set_enforce_mode")

        ok, reason = sl.validate_seal_action(sl.SealAction.WRITE_MARKER, state)
        if not ok:
            raise RuntimeError(reason or "write_marker ordering failed")

        if dry_run:
            cfg = cfg or wc.load(warden_json)
            print(f"(dry-run: would write seal marker {cfg['seal_marker']})")
        else:
            cfg = cfg or wc.load(warden_json)
            _write_seal_marker(cfg)
        state.phase_done("write_seal_marker")

        ok, reason = sl.validate_seal_action(sl.SealAction.RESTART_WARDEN, state)
        if not ok:
            raise RuntimeError(reason or "restart ordering failed")

        if dry_run:
            print(
                f"(dry-run: would coordinated-restart "
                f"{sl.WARDEN_SERVICE_NAME} / {sl.GUARDIAN_SERVICE_NAME})"
            )
        else:
            _restart_warden_for_seal()
            if not _service_running(sl.WARDEN_SERVICE_NAME):
                raise RuntimeError(
                    f"{sl.WARDEN_SERVICE_NAME} not RUNNING after restart"
                )
        state.phase_done("restart_warden")

        ok, reason = sl.validate_seal_action(sl.SealAction.VERIFY_ENFORCE, state)
        if not ok:
            raise RuntimeError(reason or "verify ordering failed")

        cfg = cfg or wc.load(warden_json)
        log_path = Path(cfg["log_path"])

        if dry_run:
            print("(dry-run: would verify enforce in warden.log)")
            state.phase_done("verify_enforce_running")
        else:
            if not sl.warden_files_indicate_enforce(
                mode=cfg["mode"],
                seal_marker_exists=wc.seal_present(cfg),
            ):
                raise RuntimeError("warden.json + seal marker do not indicate enforce")
            if wc.effective_mode(cfg, seal=True) != "enforce":
                raise RuntimeError("effective_mode is not enforce after seal")
            tail = _wait_for_enforce_log(log_path)
            if not sl.log_indicates_enforce(tail):
                raise RuntimeError(
                    f"warden.log missing enforce startup/messages: {log_path}"
                )
            state.phase_done("verify_enforce_running")

        ok, reason = sl.validate_seal_action(sl.SealAction.DEMOTE_DAILY, state)
        if not ok:
            raise RuntimeError(reason or "demote ordering failed")

        demoted = False
        if skip_demote:
            print(f"Demotion skipped: {skip_reason}")
        elif dry_run:
            print(f"(dry-run: would demote '{daily}' from Administrators)")
            demoted = True
        else:
            _demote_daily_user(daily)
            demoted = True
            print(f"Daily account '{daily}' removed from Administrators.")
        state.phase_done("demote_daily", daily_demoted=demoted)

        ok, reason = sl.validate_seal_action(sl.SealAction.RECORD_LEDGER, state)
        if not ok:
            raise RuntimeError(reason or "record ordering failed")

        if dry_run:
            print("SEAL PASS (dry-run — ledger NOT updated)")
            return 0

        log_snippet = _read_log_tail(log_path) if log_path else ""
        il.record_seal_pass(
            ledger_path,
            install_dir=str(install_dir),
            warden_enforce_verified=True,
            daily_demoted=demoted,
            daily_username=daily,
            log_snippet=log_snippet,
        )
        state.phase_done("record_ledger")
        print("SEAL PASS")
        print(f"Ledger updated: {ledger_path} (seal/verified, writer={il.SEAL_WRITER})")
        return 0

    except Exception as exc:
        print(f"SEAL FAIL: {exc}", file=sys.stderr)
        print("Daily account was NOT demoted (you should still have Administrator).", file=sys.stderr)
        return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Guided seal (step 13)")
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--install-dir", type=Path, default=Path(il.DEFAULT_INSTALL_DIR))
    ap.add_argument("--ledger-path", type=Path, default=Path(il.DEFAULT_LEDGER_PATH))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    return run_guided(
        install_dir=args.install_dir,
        ledger_path=args.ledger_path,
        dry_run=args.dry_run,
    )


if __name__ == "__main__":
    raise SystemExit(main())
