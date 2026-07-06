#!/usr/bin/env python3
"""
warden_w07_tick.py — W07 heal tick: DNS/DoH re-assert + captive bootstrap.

Invoked by binderwarden each heal cycle. Observe mode logs only; enforce applies.
Connectivity/scoped DNS may be injected via CLI for tests; on Windows the
service wrapper passes live values from PowerShell probes.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src" / "gen"))
sys.path.insert(0, str(REPO / "src" / "warden"))

import captive_logic as cl
import warden_config as wc
import warden_dns_heal as wdh


def _load_json(path: Path, default):
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _save_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _state_from_dict(d: dict) -> cl.CaptiveState:
    return cl.CaptiveState(
        phase=d.get("phase", "normal"),
        bootstrap_started_at=d.get("bootstrap_started_at"),
        captive_first_seen_at=d.get("captive_first_seen_at"),
        bootstrap_windows=list(d.get("bootstrap_windows", [])),
        last_bootstrap_end_at=d.get("last_bootstrap_end_at"),
    )


def _state_to_dict(s: cl.CaptiveState) -> dict:
    return {
        "phase": s.phase,
        "bootstrap_started_at": s.bootstrap_started_at,
        "captive_first_seen_at": s.captive_first_seen_at,
        "bootstrap_windows": s.bootstrap_windows,
        "last_bootstrap_end_at": s.last_bootstrap_end_at,
    }


def _captive_cfg(cfg: dict) -> cl.CaptiveConfig:
    return cl.CaptiveConfig(
        debounce_seconds=float(cfg.get("captive_debounce_seconds", 6)),
        poll_seconds=float(cfg.get("captive_poll_seconds", 3)),
        hard_cap_seconds=float(cfg.get("captive_hard_cap_seconds", 300)),
        rate_limit_per_24h=int(cfg.get("captive_rate_limit_per_24h", 6)),
        cooldown_minutes=float(cfg.get("captive_cooldown_minutes", 10)),
    )


def _resolve_dns_script(cfg: dict, install_dir: Path, repo_root: Path) -> Path | None:
    raw = cfg.get("configure_dns_script", install_dir / "scripts" / "configure_dns.ps1")
    script = Path(raw)
    if script.is_file():
        return script
    fallback = repo_root / "scripts" / "configure_dns.ps1"
    if fallback.is_file():
        return fallback
    return None


def _run_configure_dns(script: Path | None, install_dir: Path, repo_root: Path, verify: bool) -> tuple[int, str]:
    if script is None or not script.is_file():
        return 1, "configure_dns.ps1 missing"
    ps = [
        "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
        str(script),
        "-InstallDir", str(install_dir),
        "-RepoRoot", str(repo_root),
    ]
    if verify:
        ps.append("-Verify")
    else:
        ps.append("-WritePermittedIps")
    proc = subprocess.run(ps, capture_output=True, text=True)
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out.strip()


def _apply_bootstrap_wfp(
    wfp_exe: Path, install_dir: Path, servers: list[str], *, remove: bool,
) -> None:
    if not wfp_exe.is_file() or not servers and not remove:
        return
    spec_path = install_dir / "captive_bootstrap_spec.txt"
    if remove:
        if spec_path.is_file():
            subprocess.run([str(wfp_exe), "remove", str(spec_path)], check=False)
            spec_path.unlink(missing_ok=True)
        return
    sys.path.insert(0, str(REPO / "src" / "gen"))
    import wfp_spec as ws
    spec_path.write_text(ws.bootstrap_flat(servers), encoding="utf-8")
    subprocess.run([str(wfp_exe), "apply", str(spec_path)], check=False)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--warden-json", type=Path, required=True)
    ap.add_argument("--repo-root", type=Path, default=REPO)
    ap.add_argument("--connectivity", default="InternetAccess")
    ap.add_argument("--scoped-dns", default="", help="comma-separated DHCP DNS")
    ap.add_argument("--doh-probe-ok", action="store_true")
    ap.add_argument("--now", type=float, default=0.0)
    args = ap.parse_args()

    cfg = wc.load(args.warden_json)
    enforce = wc.effective_mode(cfg, seal=wc.seal_present(cfg)) == "enforce"
    install_dir = Path(cfg["data_dir"])
    state_path = install_dir / "captive_state.json"
    log_path = Path(cfg["log_path"])

    state = _state_from_dict(_load_json(state_path, {}))
    if args.now <= 0:
        import time
        args.now = time.monotonic()

    scoped = [s.strip() for s in args.scoped_dns.split(",") if s.strip()]
    if not cfg.get("captive_bootstrap_enabled", True):
        scoped = []

    new_state, decision = cl.decide_captive(
        state,
        _captive_cfg(cfg),
        cl.CaptiveInputs(
            args.connectivity,
            args.now,
            scoped,
            doh_probe_ok=args.doh_probe_ok,
        ),
    )
    _save_json(state_path, _state_to_dict(new_state))

    lines = list(decision.log_lines)
    dns_script = _resolve_dns_script(cfg, install_dir, args.repo_root)

    verify_rc, verify_out = _run_configure_dns(
        dns_script, install_dir, args.repo_root, verify=True,
    )
    drift = verify_rc != 0
    if drift and verify_out:
        lines.append(f"[W07] DNS/DoH drift: {verify_out.splitlines()[-1]}")
    dns_action = wdh.plan_dns_heal(drift=drift, enforce=enforce)
    if dns_action == "reapply":
        apply_rc, apply_out = _run_configure_dns(
            dns_script, install_dir, args.repo_root, verify=False,
        )
        if apply_rc == 0:
            lines.append("[enforce] DNS/DoH drift -> re-applied Families template")
        else:
            tail = apply_out.splitlines()[-1] if apply_out else f"exit {apply_rc}"
            lines.append(f"[enforce] DNS/DoH re-apply FAILED: {tail}")
    elif dns_action == "observe-log" and drift:
        lines.append("[observe] DNS/DoH drift detected (would reconfigure; dry-run)")

    wfp_exe = Path(cfg.get("wfp_exe", install_dir / "binder_wfp.exe"))
    if enforce and cfg.get("captive_bootstrap_enabled", True):
        if decision.add_bootstrap_filters:
            _apply_bootstrap_wfp(wfp_exe, install_dir, decision.bootstrap_servers, remove=False)
        if decision.remove_bootstrap_filters:
            _apply_bootstrap_wfp(wfp_exe, install_dir, [], remove=True)
    elif decision.add_bootstrap_filters or decision.remove_bootstrap_filters:
        lines.append("[observe] captive bootstrap change suppressed (dry-run)")

    if lines and log_path.parent.exists():
        with log_path.open("a", encoding="utf-8") as f:
            for line in lines:
                f.write(line + "\n")
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
