#!/usr/bin/env python3
"""Run all offline verification gates (no live machine required)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TESTS = [
    ("timelock", ["src/timelock/test_timelock.py", "timelock/test_timelock.py"]),
    ("build_blocklist", ["tools/test_build_blocklist.py"]),
    ("hosts", ["src/gen/test_hosts.py", "windows/gen/test_hosts.py"]),
    ("policy", ["src/gen/test_policy.py", "windows/gen/test_policy.py"]),
    ("firefox_policy", ["src/gen/test_firefox_policy.py", "windows/gen/test_firefox_policy.py"]),
    ("wfp_spec", ["src/gen/test_wfp_spec.py", "windows/gen/test_wfp_spec.py"]),
    ("applocker", ["src/gen/test_applocker.py", "windows/gen/test_applocker.py"]),
    ("warden_config", ["src/warden/test_warden_config.py", "windows/warden/test_warden_config.py"]),
    ("heal_logic", ["src/warden/test_heal_logic.py", "windows/warden/test_heal_logic.py"]),
    ("captive_logic", ["src/warden/test_captive_logic.py", "windows/warden/test_captive_logic.py"]),
    ("warden_dns_heal", ["src/warden/test_warden_dns_heal.py", "windows/warden/test_warden_dns_heal.py"]),
    ("acceptance", ["accept/test_acceptance.py"]),
    ("installer_logic", ["installer/test_installer_logic.py"]),
    ("account_split_logic", ["installer/test_account_split_logic.py"]),
    ("seal_logic", ["installer/test_seal_logic.py"]),
]


def resolve(candidates: list[str]) -> Path | None:
    for rel in candidates:
        p = ROOT / rel.replace("/", "\\")
        if p.exists():
            return p
    return None


def main() -> int:
    failed = []
    for name, candidates in TESTS:
        path = resolve(candidates)
        if not path:
            print(f"SKIP {name}: not found")
            continue
        print(f"--- {name} ({path.relative_to(ROOT)}) ---")
        r = subprocess.run([sys.executable, str(path)], cwd=ROOT)
        if r.returncode != 0:
            failed.append(name)
    if failed:
        print(f"FAILED: {', '.join(failed)}", file=sys.stderr)
        return 1
    print("All offline gates: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
