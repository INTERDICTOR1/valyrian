"""
seal_logic.py — pure logic for guided seal (installer step 13).

Testable without a live machine: action ordering (enforce confirmed before demote),
log/mode checks, and seal/verified writer authorization.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from installer_logic import InstallLedger, SEAL_WRITER, _latest_event_for_step

WARDEN_SERVICE_NAME = "binderwarden"
GUARDIAN_SERVICE_NAME = "binderguardian"
BINDER_ADMIN_NAME = "binderadmin"

# sc.exe / StartService: ERROR_SERVICE_ALREADY_RUNNING — peer may have respawned us.
SC_ERROR_SERVICE_ALREADY_RUNNING = 1056

SEAL_PHASES: tuple[str, ...] = (
    "precheck",
    "set_enforce_mode",
    "write_seal_marker",
    "restart_warden",
    "verify_enforce_running",
    "demote_daily",
    "record_ledger",
)

ENFORCE_STARTUP_SNIPPET = "warden started (ENFORCE)"


class SealAction(str, Enum):
    SET_ENFORCE = "set_enforce_mode"
    WRITE_MARKER = "write_seal_marker"
    RESTART_WARDEN = "restart_warden"
    VERIFY_ENFORCE = "verify_enforce_running"
    DEMOTE_DAILY = "demote_daily"
    RECORD_LEDGER = "record_ledger"


@dataclass
class SealState:
    completed: set[str] = field(default_factory=set)
    enforce_mode_set: bool = False
    seal_marker_written: bool = False
    service_restarted: bool = False
    enforce_verified: bool = False
    daily_demoted: bool = False

    def phase_done(self, phase: str, *, daily_demoted: bool = False) -> None:
        self.completed.add(phase)
        if phase == "set_enforce_mode":
            self.enforce_mode_set = True
        elif phase == "write_seal_marker":
            self.seal_marker_written = True
        elif phase == "restart_warden":
            self.service_restarted = True
        elif phase == "verify_enforce_running":
            self.enforce_verified = True
        elif phase == "demote_daily":
            if daily_demoted:
                self.daily_demoted = True


def can_demote_daily(*, enforce_verified: bool,
                     phases_completed: set[str]) -> tuple[bool, str | None]:
    """Demote-safety: daily account demotion only after enforce mode is confirmed."""
    if not enforce_verified:
        return False, "warden enforce not verified — demotion blocked"
    if "verify_enforce_running" not in phases_completed:
        return False, "verify_enforce_running incomplete — demotion blocked"
    return True, None


def validate_seal_action(
    action: SealAction | str,
    state: SealState,
) -> tuple[bool, str | None]:
    act = (
        SealAction(action)
        if isinstance(action, str) and action in SealAction._value2member_map_
        else action
    )

    if act == SealAction.SET_ENFORCE:
        return True, None

    if act == SealAction.WRITE_MARKER:
        if not state.enforce_mode_set:
            return False, "set_enforce_mode must complete before write_seal_marker"
        return True, None

    if act == SealAction.RESTART_WARDEN:
        if not state.seal_marker_written:
            return False, "write_seal_marker must complete before restart_warden"
        return True, None

    if act == SealAction.VERIFY_ENFORCE:
        if not state.service_restarted:
            return False, "restart_warden must complete before verify_enforce_running"
        return True, None

    if act == SealAction.DEMOTE_DAILY:
        return can_demote_daily(
            enforce_verified=state.enforce_verified,
            phases_completed=state.completed,
        )

    if act == SealAction.RECORD_LEDGER:
        ok, reason = can_demote_daily(
            enforce_verified=state.enforce_verified,
            phases_completed=state.completed,
        )
        if not ok:
            return False, reason
        if "demote_daily" not in state.completed:
            return False, "demote_daily must complete before record_ledger"
        return True, None

    return True, None


def service_start_acceptable(exit_code: int, *, running: bool) -> bool:
    """True when sc.exe start succeeded or the service is already RUNNING (1056).

    The seal goal is a running warden that will load enforce+SEALED on startup.
    Guardian mutual-respawn can satisfy that before our start call returns 1056.
    """
    if exit_code == 0:
        return True
    return exit_code == SC_ERROR_SERVICE_ALREADY_RUNNING and running


def log_indicates_enforce(log_text: str) -> bool:
    """True if warden log shows post-seal enforce mode (not observe-only startup)."""
    if ENFORCE_STARTUP_SNIPPET in log_text:
        return True
    return "[enforce]" in log_text


def warden_files_indicate_enforce(*, mode: str, seal_marker_exists: bool) -> bool:
    return mode == "enforce" and seal_marker_exists


def daily_username_from_ledger(ledger: InstallLedger) -> str | None:
    ev = _latest_event_for_step(ledger.events, "account_split")
    if ev and ev.evidence:
        name = ev.evidence.get("daily_username")
        if isinstance(name, str) and name.strip():
            return name.strip()
    return None


def should_skip_demote(username: str | None) -> tuple[bool, str | None]:
    if not username:
        return True, "no daily username — demotion skipped"
    if username.lower() == BINDER_ADMIN_NAME.lower():
        return True, f"will not demote override admin '{BINDER_ADMIN_NAME}'"
    return False, None


def valid_seal_evidence(evidence: dict[str, Any] | None) -> bool:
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
    if not evidence.get("warden_enforce_verified"):
        return False
    return True


def seal_verified(events: list) -> bool:
    ev = _latest_event_for_step(events, "seal")
    if ev is None or ev.status != "verified":
        return False
    if ev.writer != SEAL_WRITER:
        return False
    return valid_seal_evidence(ev.evidence)


def seal_action_plan() -> list[dict[str, str]]:
    return [
        {"phase": "set_enforce_mode", "action": "Set mode=enforce in warden.json"},
        {"phase": "write_seal_marker", "action": "Create SEALED marker file"},
        {
            "phase": "restart_warden",
            "action": (
                "Coordinated restart: stop binderguardian, stop binderwarden, "
                "wait STOPPED, start warden (1056 OK if RUNNING), restart guardian"
            ),
        },
        {
            "phase": "verify_enforce_running",
            "action": (
                "Confirm warden.log shows enforce mode "
                f"({ENFORCE_STARTUP_SNIPPET!r} or [enforce]) — not start exit code"
            ),
        },
        {"phase": "demote_daily", "action": "Remove daily account from Administrators (LAST)"},
        {"phase": "record_ledger", "action": "Append seal/verified to hash chain (seal.py only)"},
    ]
