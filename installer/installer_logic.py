"""
installer_logic.py — pure logic for the Valyrian guided installer.

Testable without a live machine: step ordering, ledger folding, seal prerequisites,
warden path invariants, binary manifest verification, and typed-confirmation helpers.
The PowerShell wizard (Install-Valyrian.ps1) calls into this module for gates.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ordered installer steps. Each must reach status "verified" before seal.
STEPS: tuple[str, ...] = (
    "preflight",
    "blocking_source",
    "timelock_calibrate",
    "recovery_test",
    "account_split",
    "vault_off_machine",
    "apply_layers",
    "smart_app_control",
    "install_services",
    "reboot_survival",
    "adversarial_test",
    "bitlocker",
    "seal",
)

SEAL_REQUIRES: frozenset[str] = frozenset({
    "recovery_test",
    "reboot_survival",
    "vault_off_machine",
})

DEFAULT_INSTALL_DIR = r"C:\ProgramData\binder"
DEFAULT_LEDGER_PATH = r"C:\ProgramData\binder\install-ledger.json"

RECOVERY_TEST_WRITER = "recovery_test.py"
ACCOUNT_SPLIT_WRITER = "account_split.py"
SEAL_WRITER = "seal.py"

REQUIRED_WARDEN_KEYS = (
    "mode", "heal_interval_seconds", "data_dir", "spec_path",
    "browser_policy_reg", "firefox_policy_reg", "hosts_block",
    "log_path", "seal_marker",
)

RUNTIME_PATH_KEYS = (
    "spec_path", "browser_policy_reg", "firefox_policy_reg",
    "hosts_block", "log_path", "seal_marker", "data_dir",
)

BINARY_NAMES = (
    "binder_wfp.exe",
    "binder_warden.exe",
    "binder_guardian.exe",
)

EMBEDDED_PYTHON_REL = Path("python") / "python.exe"

# Pre-built blocklists shipped under release/config/ (offline install default).
RELEASE_BLOCKLIST_FILES: tuple[str, ...] = (
    "config/blocklist.txt",
    "config/blocklist_enforced.txt",
    "config/blocklist.lock.json",
    "config/doh_permitted.txt",
)

REFRESH_BLOCKLIST_PHRASE = "REFRESH BLOCKLIST FROM UPSTREAM"

_GENESIS_HASH = "genesis"
_WIN_DRIVE_ABS = re.compile(r"^[A-Za-z]:\\")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class LedgerEvent:
    step: str
    status: str  # in-progress | done | verified | failed | skipped
    ts: str
    note: str = ""
    evidence: dict[str, Any] | None = None
    writer: str = ""
    prev_hash: str = ""
    event_hash: str = ""


def _normalize_windows_path(path: str) -> str:
    """Lowercase, backslashes, no trailing slash."""
    return str(Path(path)).replace("/", "\\").rstrip("\\").lower()


def path_under_install_dir(path: str, install_dir: str) -> tuple[bool, str | None]:
    """Return (ok, reason) for a runtime path vs the permanent install dir."""
    if not path or not str(path).strip():
        return False, "empty path"
    raw = str(path).strip()
    norm = _normalize_windows_path(raw)
    install = _normalize_windows_path(install_dir)

    if not _WIN_DRIVE_ABS.match(raw.strip()):
        return False, f"not an absolute Windows path: {path!r}"

    if norm == install or norm.startswith(install + "\\"):
        return True, None

    # Any other drive-letter absolute path is outside the install dir.
    return False, f"outside install dir ({install_dir}): {path!r}"


def warden_paths_use_install_dir(warden_json: dict[str, Any],
                                 install_dir: str = DEFAULT_INSTALL_DIR) -> tuple[bool, list[str]]:
    """Runtime paths must live under the permanent install dir, not repo or other drives."""
    problems: list[str] = []
    for key in REQUIRED_WARDEN_KEYS:
        if key not in warden_json:
            problems.append(f"missing key: {key}")
    for key in RUNTIME_PATH_KEYS:
        val = warden_json.get(key)
        if val is None or str(val).strip() == "":
            problems.append(f"missing or empty: {key}")
            continue
        ok, reason = path_under_install_dir(str(val), install_dir)
        if not ok:
            problems.append(f"{key}: {reason}")
    return (len(problems) == 0, problems)


def _event_digest_payload(ev: LedgerEvent) -> str:
    body = {
        "step": ev.step,
        "status": ev.status,
        "ts": ev.ts,
        "note": ev.note,
        "evidence": ev.evidence,
        "writer": ev.writer,
        "prev_hash": ev.prev_hash,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def compute_event_hash(ev: LedgerEvent) -> str:
    return hashlib.sha256(_event_digest_payload(ev).encode("utf-8")).hexdigest()


def validate_ledger_chain(events: list[LedgerEvent]) -> tuple[bool, list[str]]:
    """Verify hash chain: each event_hash = SHA256(payload), prev_hash links prior."""
    if not events:
        return True, []
    problems: list[str] = []
    expected_prev = _GENESIS_HASH
    for i, ev in enumerate(events):
        if not ev.event_hash or not ev.prev_hash:
            problems.append(f"event {i} ({ev.step}): missing hash fields (legacy or hand-edited)")
            continue
        if ev.prev_hash != expected_prev:
            problems.append(
                f"event {i} ({ev.step}): prev_hash mismatch "
                f"(expected {expected_prev[:16]}..., got {ev.prev_hash[:16]}...)"
            )
        recomputed = compute_event_hash(ev)
        if ev.event_hash != recomputed:
            problems.append(f"event {i} ({ev.step}): event_hash tampered")
        expected_prev = ev.event_hash
    return (len(problems) == 0, problems)


def _valid_recovery_evidence(evidence: dict[str, Any] | None) -> bool:
    if not evidence:
        return False
    required = {"writer", "grind_t", "calib_rate_sq_per_s", "decrypt_ok", "account_cycle"}
    if not required.issubset(evidence.keys()):
        return False
    if evidence.get("writer") != RECOVERY_TEST_WRITER:
        return False
    if not evidence.get("decrypt_ok"):
        return False
    if not evidence.get("account_cycle"):
        return False
    return int(evidence.get("grind_t", 0)) >= 50


def _valid_seal_evidence(evidence: dict[str, Any] | None) -> bool:
    if not evidence:
        return False
    required = {
        "writer", "install_dir", "warden_enforce_verified",
        "daily_demoted", "daily_username",
    }
    if not required.issubset(evidence.keys()):
        return False
    if evidence.get("writer") != SEAL_WRITER:
        return False
    return bool(evidence.get("warden_enforce_verified"))


def seal_verified(events: list[LedgerEvent]) -> bool:
    ev = _latest_event_for_step(events, "seal")
    if ev is None or ev.status != "verified":
        return False
    if ev.writer != SEAL_WRITER:
        return False
    return _valid_seal_evidence(ev.evidence)


def resolve_seal_marker_path(
    install_dir: str,
    warden_config_path: Path | str | None = None,
) -> Path:
    """Return the SEALED marker path from warden.json or install_dir/SEALED."""
    install = Path(normalize_install_dir(install_dir))
    cfg_path = Path(warden_config_path) if warden_config_path else install / "warden.json"
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            raw = cfg.get("seal_marker")
            if raw:
                return Path(str(raw))
        except (json.JSONDecodeError, OSError):
            pass
    return install / "SEALED"


def installation_sealed(
    ledger_path: Path | str,
    install_dir: str = DEFAULT_INSTALL_DIR,
) -> tuple[bool, dict[str, Any]]:
    """True when seal/verified is in the ledger AND the SEALED marker file exists."""
    led = InstallLedger(ledger_path)
    ledger_ok = seal_verified(led.events)
    marker_path = resolve_seal_marker_path(install_dir)
    marker_ok = marker_path.is_file()
    return ledger_ok and marker_ok, {
        "seal_ledger_verified": ledger_ok,
        "seal_marker_present": marker_ok,
        "seal_marker_path": str(marker_path),
    }


def _sealed_body(install_dir: str) -> str:
    return (
        "What to expect:\n"
        "  - Warden runs in enforce mode; guardian keeps services and blocks healed.\n"
        "  - Bypass attempts (DNS change, service stop, policy edits) are resisted.\n\n"
        "Recovery (binderadmin override):\n"
        "  - Complete the time-lock cooling-off grind to decrypt the vault password.\n"
        "  - A full disk wipe/reinstall is the only faster escape.\n\n"
        f"Install directory: {install_dir}\n"
        "Read docs/SAFETY.md and docs/DEPLOYMENT.md before attempting recovery."
    )


def sealed_startup_message(install_dir: str = DEFAULT_INSTALL_DIR) -> str:
    return (
        "Valyrian is already sealed and enforcing; no further installer action is "
        "possible without the time-lock override.\n\n"
        + _sealed_body(install_dir)
    )


def sealed_completion_message(install_dir: str = DEFAULT_INSTALL_DIR) -> str:
    return (
        "Valyrian is SEALED and ENFORCING.\n"
        "The guided installer has finished; there are no further steps.\n\n"
        + _sealed_body(install_dir)
    )


def evaluate_installer_startup(
    ledger_path: Path | str,
    install_dir: str = DEFAULT_INSTALL_DIR,
) -> dict[str, Any]:
    """Installer entry/resume gate: sealed systems have no next step."""
    led = InstallLedger(ledger_path)
    sealed, details = installation_sealed(ledger_path, install_dir)
    return {
        "next": None if sealed else led.next_step(),
        "fully_sealed": sealed,
        "seal_ledger_verified": details["seal_ledger_verified"],
        "seal_marker_present": details["seal_marker_present"],
        "seal_marker_path": details["seal_marker_path"],
        "startup_message": sealed_startup_message(install_dir) if sealed else "",
        "completion_message": sealed_completion_message(install_dir) if sealed else "",
        "fold": led.fold(),
    }


def _latest_event_for_step(events: list[LedgerEvent], step: str) -> LedgerEvent | None:
    for ev in reversed(events):
        if ev.step == step:
            return ev
    return None


def recovery_test_verified(events: list[LedgerEvent]) -> bool:
    """True only if the latest recovery_test event is verified with recovery_test.py evidence."""
    ev = _latest_event_for_step(events, "recovery_test")
    if ev is None or ev.status != "verified":
        return False
    if ev.writer != RECOVERY_TEST_WRITER:
        return False
    return _valid_recovery_evidence(ev.evidence)


class InstallLedger:
    """Append-only progress ledger with hash chain; latest event per step wins."""

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.events: list[LedgerEvent] = []
        if self.path.exists():
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            for e in raw.get("events", []):
                self.events.append(LedgerEvent(
                    step=e["step"],
                    status=e["status"],
                    ts=e["ts"],
                    note=e.get("note", ""),
                    evidence=e.get("evidence"),
                    writer=e.get("writer", ""),
                    prev_hash=e.get("prev_hash", ""),
                    event_hash=e.get("event_hash", ""),
                ))

    def chain_valid(self) -> tuple[bool, list[str]]:
        return validate_ledger_chain(self.events)

    def append(self, step: str, status: str, note: str = "",
               evidence: dict[str, Any] | None = None,
               writer: str = "Install-Valyrian.ps1") -> LedgerEvent:
        if step == "recovery_test" and status == "verified":
            raise PermissionError(
                f"recovery_test/verified may only be written by {RECOVERY_TEST_WRITER}. "
                f"Run: python installer/recovery_test.py"
            )
        if step == "account_split" and status == "verified":
            raise PermissionError(
                f"account_split/verified may only be written by {ACCOUNT_SPLIT_WRITER}. "
                f"Run: python installer/account_split.py"
            )
        if step == "seal" and status == "verified":
            raise PermissionError(
                f"seal/verified may only be written by {SEAL_WRITER}. "
                f"Run: python installer/seal.py"
            )
        prev = self.events[-1].event_hash if self.events else _GENESIS_HASH
        ev = LedgerEvent(
            step=step, status=status, ts=utc_now(), note=note,
            evidence=evidence, writer=writer, prev_hash=prev, event_hash="",
        )
        ev.event_hash = compute_event_hash(ev)
        self.events.append(ev)
        self._flush()
        return ev

    def _flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"events": [asdict(e) for e in self.events]}
        self.path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def fold(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for ev in self.events:
            out[ev.step] = ev.status
        return out

    def latest(self, step: str) -> str | None:
        ev = _latest_event_for_step(self.events, step)
        return ev.status if ev else None

    def is_verified(self, step: str) -> bool:
        if step == "recovery_test":
            return recovery_test_verified(self.events)
        if step == "seal":
            return seal_verified(self.events)
        return self.latest(step) == "verified"

    def next_step(self) -> str | None:
        if seal_verified(self.events):
            return None
        for step in STEPS:
            if not self.is_verified(step):
                return step
        return None

    def seal_blockers(self) -> list[str]:
        blockers: list[str] = []
        ok, chain_problems = self.chain_valid()
        if not ok:
            blockers.append("LEDGER HASH CHAIN INVALID — safety gates may be forged")
            blockers.extend(chain_problems)
        for req in SEAL_REQUIRES:
            if req == "recovery_test":
                if not recovery_test_verified(self.events):
                    blockers.append("recovery_test not verified by recovery_test.py")
            elif not self.is_verified(req):
                blockers.append(f"{req} not verified")
        folded = self.fold()
        if folded.get("seal") == "verified":
            blockers.append("already sealed")
        return blockers


def evaluate_seal_precheck(ledger_path: Path | str) -> dict[str, Any]:
    """Seal step gate: hash chain + SEAL_REQUIRES via InstallLedger instance methods.

    Returns a JSON-serializable dict for Install-Valyrian.ps1. On unexpected errors
    sets error_kind='precheck_error' and chain_ok=None so callers must NOT treat
    code failures as ledger tamper.
    """
    try:
        led = InstallLedger(ledger_path)
        chain_ok, chain_err = led.chain_valid()
        blockers = led.seal_blockers()
        return {
            "ok": chain_ok and len(blockers) == 0,
            "chain_ok": chain_ok,
            "chain_err": list(chain_err),
            "blockers": list(blockers),
            "error": None,
            "error_kind": None,
        }
    except Exception as exc:
        return {
            "ok": False,
            "chain_ok": None,
            "chain_err": [],
            "blockers": [],
            "error": f"{type(exc).__name__}: {exc}",
            "error_kind": "precheck_error",
        }


def record_recovery_test_pass(
    ledger_path: Path | str,
    *,
    grind_t: int,
    calib_rate_sq_per_s: float,
    target_seconds: int,
    test_admin: str,
) -> LedgerEvent:
    """ONLY entry point for recovery_test/verified. Called after grind->decrypt->login."""
    led = InstallLedger(ledger_path)
    chain_ok, chain_problems = led.chain_valid()
    if not chain_ok:
        raise ValueError(
            "cannot record recovery test pass: ledger chain invalid: "
            + "; ".join(chain_problems)
        )
    prev = led.events[-1].event_hash if led.events else _GENESIS_HASH
    evidence = {
        "writer": RECOVERY_TEST_WRITER,
        "grind_t": grind_t,
        "calib_rate_sq_per_s": calib_rate_sq_per_s,
        "target_seconds": target_seconds,
        "decrypt_ok": True,
        "account_cycle": True,
        "test_admin": test_admin,
    }
    ev = LedgerEvent(
        step="recovery_test",
        status="verified",
        ts=utc_now(),
        note="grind->decrypt->account cycle PASS",
        evidence=evidence,
        writer=RECOVERY_TEST_WRITER,
        prev_hash=prev,
        event_hash="",
    )
    ev.event_hash = compute_event_hash(ev)
    led.events.append(ev)
    led._flush()
    return ev


def record_account_split_pass(
    ledger_path: Path | str,
    *,
    vault_path: str,
    vault_sha256: str,
    cooling_off_hours: int,
    grind_t: int,
    calib_rate_sq_per_s: float,
    microsoft_account_gate: bool,
    daily_username: str,
) -> list[LedgerEvent]:
    """ONLY entry point for account_split/verified (+ vault_off_machine when copied)."""
    led = InstallLedger(ledger_path)
    chain_ok, chain_problems = led.chain_valid()
    if not chain_ok:
        raise ValueError(
            "cannot record account split pass: ledger chain invalid: "
            + "; ".join(chain_problems)
        )
    prev = led.events[-1].event_hash if led.events else _GENESIS_HASH
    evidence = {
        "writer": ACCOUNT_SPLIT_WRITER,
        "admin_name": "binderadmin",
        "admin_logon_verified": True,
        "vault_path": vault_path,
        "vault_sha256": vault_sha256,
        "demote_policy": "defer_to_seal",
        "daily_demoted": False,
        "vault_copied_off_machine": True,
        "microsoft_account_gate": microsoft_account_gate,
        "daily_username": daily_username,
        "cooling_off_hours": cooling_off_hours,
        "grind_t": grind_t,
        "calib_rate_sq_per_s": calib_rate_sq_per_s,
    }
    ev = LedgerEvent(
        step="account_split",
        status="verified",
        ts=utc_now(),
        note="guided split; demote_policy=defer_to_seal",
        evidence=evidence,
        writer=ACCOUNT_SPLIT_WRITER,
        prev_hash=prev,
        event_hash="",
    )
    ev.event_hash = compute_event_hash(ev)
    led.events.append(ev)

    prev = ev.event_hash
    ev2 = LedgerEvent(
        step="vault_off_machine",
        status="verified",
        ts=utc_now(),
        note="vault copy confirmed during account_split.py",
        evidence={
            "writer": ACCOUNT_SPLIT_WRITER,
            "vault_path": vault_path,
            "vault_sha256": vault_sha256,
        },
        writer=ACCOUNT_SPLIT_WRITER,
        prev_hash=prev,
        event_hash="",
    )
    ev2.event_hash = compute_event_hash(ev2)
    led.events.append(ev2)
    led._flush()
    return [ev, ev2]


def record_seal_pass(
    ledger_path: Path | str,
    *,
    install_dir: str,
    warden_enforce_verified: bool,
    daily_demoted: bool,
    daily_username: str,
    log_snippet: str = "",
) -> LedgerEvent:
    """ONLY entry point for seal/verified."""
    pre = evaluate_seal_precheck(ledger_path)
    if pre.get("error_kind") == "precheck_error":
        raise ValueError(f"seal precheck error: {pre.get('error')}")
    if not pre.get("chain_ok"):
        raise ValueError("seal precheck: ledger hash chain invalid")
    if pre.get("blockers"):
        raise ValueError(
            "seal precheck blockers: " + "; ".join(pre["blockers"])
        )

    led = InstallLedger(ledger_path)
    prev = led.events[-1].event_hash if led.events else _GENESIS_HASH
    evidence = {
        "writer": SEAL_WRITER,
        "install_dir": install_dir,
        "warden_enforce_verified": warden_enforce_verified,
        "daily_demoted": daily_demoted,
        "daily_username": daily_username,
        "demote_policy": "applied_at_seal",
        "log_snippet": log_snippet[:200],
    }
    ev = LedgerEvent(
        step="seal",
        status="verified",
        ts=utc_now(),
        note="guided seal complete",
        evidence=evidence,
        writer=SEAL_WRITER,
        prev_hash=prev,
        event_hash="",
    )
    ev.event_hash = compute_event_hash(ev)
    led.events.append(ev)
    led._flush()
    return ev


def step_index(step: str) -> int:
    try:
        return STEPS.index(step)
    except ValueError as exc:
        raise ValueError(f"unknown step: {step}") from exc


def can_start_step(ledger: InstallLedger, step: str) -> tuple[bool, str]:
    """All prior steps must be verified (or skipped where allowed)."""
    idx = step_index(step)
    folded = ledger.fold()
    for prior in STEPS[:idx]:
        if prior == "recovery_test":
            if not recovery_test_verified(ledger.events):
                return False, "blocked: recovery_test not verified by recovery_test.py"
            continue
        st = folded.get(prior)
        if st not in ("verified", "skipped"):
            return False, f"blocked: {prior} is {st or 'pending'}"
    return True, "ok"


def normalize_install_dir(path: str) -> str:
    return str(Path(path)).rstrip("\\/")


def parse_sha256sums(path: Path) -> dict[str, str]:
    """Parse SHA256SUMS.txt lines: '<hex>  <relative/path>'."""
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].lower(), parts[1].strip()
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            out[name.replace("\\", "/")] = digest
    return out


def embedded_python_path(release_dir: Path | str) -> Path:
    return Path(release_dir) / "python" / "python.exe"


def bootstrap_embedded_python(release_dir: Path | str) -> tuple[bool, list[str]]:
    """Offline repair: pip-install vendored wheels if site-packages is empty."""
    release = Path(release_dir)
    python_exe = embedded_python_path(release)
    wheels = release / "python" / "wheels"
    if not python_exe.exists():
        return False, ["missing release/python/python.exe"]
    if not wheels.is_dir() or not list(wheels.glob("*.whl")):
        return False, ["missing release/python/wheels/*.whl"]
    try:
        subprocess.run(
            [
                str(python_exe), "-m", "pip", "install",
                "--no-index", f"--find-links={wheels}",
                "cryptography", "certifi",
            ],
            check=True,
            cwd=release / "python",
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        return False, [f"pip bootstrap failed: {exc.stderr or exc}"]
    return True, []


def verify_embedded_python(
    release_dir: Path | str,
    repo_root: Path | str | None = None,
    manifest_path: Path | None = None,
) -> tuple[bool, list[str]]:
    """Confirm bundled python.exe exists, hashes match, and imports cryptography + timelock."""
    release = Path(release_dir)
    repo = Path(repo_root) if repo_root else release.parent.parent
    manifest = manifest_path or (release / "SHA256SUMS.txt")
    expected = parse_sha256sums(manifest)
    problems: list[str] = []

    python_exe = embedded_python_path(release)
    if not python_exe.exists():
        return False, ["missing: release/python/python.exe"]

    rel_exe = "python/python.exe"
    if rel_exe in expected:
        actual = hashlib.sha256(python_exe.read_bytes()).hexdigest()
        if actual != expected[rel_exe]:
            problems.append(f"{rel_exe}: sha256 mismatch")

    for rel, digest in expected.items():
        if not rel.replace("\\", "/").startswith("python/"):
            continue
        p = release / rel.replace("/", "\\")
        if not p.is_file():
            problems.append(f"missing: {rel}")
            continue
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        if actual != digest:
            problems.append(f"{rel}: sha256 mismatch")

    # Runtime import gate (no system Python required)
    inst = json.dumps(str((repo / "installer").resolve()))
    tl = json.dumps(str((repo / "src" / "timelock").resolve()))
    code = (
        f"import sys; sys.path.insert(0, {inst}); sys.path.insert(0, {tl}); "
        "import certifi, cryptography, installer_logic, timelock; "
        "print(cryptography.__version__, certifi.__version__)"
    )
    env = dict(**os.environ)
    proc = subprocess.run(
        [str(python_exe), "-c", code],
        cwd=str(release / "python"),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        if "No module named 'cryptography'" in err:
            ok, boot_errs = bootstrap_embedded_python(release)
            if not ok:
                problems.extend(boot_errs)
            else:
                proc = subprocess.run(
                    [str(python_exe), "-c", code],
                    cwd=str(release / "python"),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
        if proc.returncode != 0:
            problems.append(
                f"embedded python import failed (exit {proc.returncode}): "
                f"{(proc.stderr or proc.stdout or err).strip()}"
            )

    return (len(problems) == 0, problems)


def verify_release_blocklists(
    release_dir: Path | str,
    manifest_path: Path | str | None = None,
) -> tuple[bool, list[str]]:
    """Confirm prebuilt blocklist artifacts exist in release/ and match SHA256SUMS."""
    release = Path(release_dir)
    manifest = Path(manifest_path) if manifest_path else (release / "SHA256SUMS.txt")
    expected = parse_sha256sums(manifest) if manifest.is_file() else {}
    problems: list[str] = []

    for rel in RELEASE_BLOCKLIST_FILES:
        p = release / rel.replace("/", os.sep)
        if not p.is_file():
            problems.append(f"missing: release/{rel}")
            continue
        if rel in expected:
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            if actual != expected[rel]:
                problems.append(f"{rel}: sha256 mismatch (got {actual}, want {expected[rel]})")

    return (len(problems) == 0, problems)


def stage_prebuilt_blocklists(
    release_dir: Path | str,
    install_dir: Path | str,
    repo_root: Path | str | None = None,
    manifest_path: Path | str | None = None,
) -> tuple[bool, list[str]]:
    """Copy checksum-verified release/config blocklists into repo config/ and install dir."""
    release = Path(release_dir)
    install = Path(install_dir)
    repo = Path(repo_root) if repo_root else release.parent
    ok, probs = verify_release_blocklists(release, manifest_path)
    if not ok:
        return False, probs

    dest_dirs = [repo / "config", install / "config"]
    for rel in RELEASE_BLOCKLIST_FILES:
        src = release / rel.replace("/", os.sep)
        name = Path(rel).name
        for dest_dir in dest_dirs:
            dest_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest_dir / name)
    return True, []


def verify_binaries(release_dir: Path,
                    manifest_path: Path | None = None,
                    repo_root: Path | str | None = None) -> tuple[bool, list[str]]:
    """Verify release exes + embedded Python (hashes + import smoke test)."""
    release = Path(release_dir)
    manifest = manifest_path or (release / "SHA256SUMS.txt")
    expected = parse_sha256sums(manifest)
    problems: list[str] = []
    for name in BINARY_NAMES:
        exe = release / name
        if not exe.exists():
            problems.append(f"missing: {name}")
            continue
        if name in expected:
            actual = hashlib.sha256(exe.read_bytes()).hexdigest()
            if actual != expected[name]:
                problems.append(f"{name}: sha256 mismatch (got {actual}, want {expected[name]})")
    py_ok, py_probs = verify_embedded_python(release, repo_root=repo_root, manifest_path=manifest)
    if not py_ok:
        problems.extend(py_probs)
    bl_ok, bl_probs = verify_release_blocklists(release, manifest)
    if not bl_ok:
        problems.extend(bl_probs)
    return (len(problems) == 0, problems)


def typed_confirmation_valid(phrase_required: str, user_input: str) -> bool:
    return user_input.strip() == phrase_required.strip()


def seal_confirmation_phrase(install_dir: str = DEFAULT_INSTALL_DIR) -> str:
    return f"I understand admin override requires the full cooling-off grind and only a disk wipe is faster ({install_dir})"


def blocking_mode_choices() -> dict[str, str]:
    return {
        "resolver_only": "Cloudflare Families resolver + WFP lock (recommended)",
        "resolver_plus_list": "Resolver + enforced hosts/browser URLBlocklist (example domains)",
        "custom_resolver": "Custom approved resolver IPs (advanced)",
    }


def hours_to_label(hours: int) -> str:
    return {24: "24 hours", 48: "48 hours (default)", 72: "72 hours"}.get(hours, f"{hours} hours")


def smart_app_control_guidance() -> str:
    return (
        "Windows Smart App Control / WDAC may block unsigned service binaries "
        "(service start error 4551). Options: (1) disable Smart App Control "
        "(one-click, reduces system-wide app blocking), or (2) sign the binaries "
        "with a real code-signing certificate. The installer will not disable SAC silently."
    )


def adversarial_checklist() -> list[str]:
    return [
        "Firefox: verify DoH stays off after browsing",
        "Chrome/Edge: verify sites load (DnsOverHttpsMode=off) and blocklist applies",
        "Try changing adapter DNS to 8.8.8.8 (should fail while WFP active)",
        "Try a DoH-capable browser not covered by policy (should still fail at DNS layer)",
        "Verify normal sites (bank, email, work tools) still work",
        "Verify dev tools / VPN behavior matches your allowlist expectations",
    ]


def recovery_test_params() -> dict[str, Any]:
    """Throwaway vault parameters for the mandatory recovery gate."""
    return {
        "test_admin_name": "bindertestadmin",
        "target_seconds": 5,
        "description": "5-second puzzle; proves grind->decrypt->login before real vault",
    }


# Standalone scripts that hand off back to the guided installer print these on success.
HANDOFF_NEXT_ACTION: dict[str, str] = {
    "recovery_test": (
        "Recovery test passed. Next: re-run installer\\Install-Valyrian.ps1 "
        "to continue installation."
    ),
    "account_split": (
        "Account split passed. Next: re-run installer\\Install-Valyrian.ps1 "
        "to continue installation."
    ),
}


def handoff_next_action(step: str) -> str:
    """Next-step message after a handoff script succeeds (printed to stdout)."""
    try:
        return HANDOFF_NEXT_ACTION[step]
    except KeyError as exc:
        raise ValueError(f"unknown handoff step: {step}") from exc
