"""
account_split_logic.py — pure logic for guided account split (installer step 5).

Testable without a live machine: Microsoft-account detection, phase ordering,
and the demote-safety invariant (never demote daily before binderadmin verified).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from installer_logic import InstallLedger, _latest_event_for_step, recovery_test_verified

BINDER_ADMIN_NAME = "binderadmin"
ACCOUNT_SPLIT_WRITER = "account_split.py"

DEMOTE_POLICY = "defer_to_seal"

MS_ACCOUNT_CONFIRMATION = "I WILL USE LOCAL BINDERADMIN FOR OVERRIDE"
CREATE_ADMIN_CONFIRMATION = "CREATE BINDERADMIN"
VAULT_COPIED_CONFIRMATION = "VAULT COPIED OFF MACHINE"

# Ordered phases for the guided helper (offline-plan documentation + state machine).
PHASES: tuple[str, ...] = (
    "precheck",
    "microsoft_account_gate",
    "confirm_create_admin",
    "generate_vault",
    "create_admin_account",
    "verify_admin_logon",
    "vault_off_machine_confirm",
    "complete",
)

# Irreversible-ish actions that must follow verify_admin_logon before any demotion.
PRE_DEMOTE_REQUIRED: frozenset[str] = frozenset({
    "create_admin_account",
    "verify_admin_logon",
})


class SplitAction(str, Enum):
    CREATE_VAULT = "generate_vault"
    CREATE_ADMIN = "create_admin_account"
    VERIFY_LOGON = "verify_admin_logon"
    DEMOTE_DAILY = "demote_daily"
    VAULT_COPY_CONFIRM = "vault_off_machine_confirm"


@dataclass
class AccountSplitState:
    """Tracks completed phases for ordering guards."""

    completed: set[str] = field(default_factory=set)
    admin_created: bool = False
    admin_logon_verified: bool = False
    vault_saved: bool = False
    vault_copied_off_machine: bool = False
    demote_policy: str = DEMOTE_POLICY

    def phase_done(self, phase: str) -> None:
        self.completed.add(phase)
        if phase == "create_admin_account":
            self.admin_created = True
        elif phase == "verify_admin_logon":
            self.admin_logon_verified = True
        elif phase == "generate_vault":
            self.vault_saved = True
        elif phase == "vault_off_machine_confirm":
            self.vault_copied_off_machine = True


def is_microsoft_account(principal_source: str | None) -> bool:
    src = (principal_source or "").strip().lower().replace(" ", "")
    return src in ("microsoftaccount", "azuread", "aad")


def demote_policy() -> str:
    return DEMOTE_POLICY


def demote_policy_description() -> str:
    return (
        "Daily account remains in Administrators until seal (step 13). "
        f"'{BINDER_ADMIN_NAME}' is the local time-lock override account. "
        "Final demotion of the daily account happens at seal, not during account split."
    )


def can_demote_daily(*, admin_logon_verified: bool,
                     phases_completed: set[str]) -> tuple[bool, str | None]:
    """Demote-safety gate: never demote daily before new admin logon is verified."""
    if not admin_logon_verified:
        return False, "binderadmin logon not verified — demotion blocked"
    if "verify_admin_logon" not in phases_completed:
        return False, "verify_admin_logon phase incomplete — demotion blocked"
    if not PRE_DEMOTE_REQUIRED.issubset(phases_completed):
        missing = PRE_DEMOTE_REQUIRED - phases_completed
        return False, f"prerequisite phases missing: {sorted(missing)}"
    return True, None


def validate_action(
    action: SplitAction | str,
    state: AccountSplitState,
    *,
    demotion_requested: bool = False,
) -> tuple[bool, str | None]:
    """Ordering invariant for irreversible sub-steps."""
    act = SplitAction(action) if isinstance(action, str) and action in SplitAction._value2member_map_ else action

    if act == SplitAction.DEMOTE_DAILY or demotion_requested:
        ok, reason = can_demote_daily(
            admin_logon_verified=state.admin_logon_verified,
            phases_completed=state.completed,
        )
        if not ok:
            return False, reason
        if state.demote_policy == DEMOTE_POLICY:
            return False, (
                f"demote_policy={DEMOTE_POLICY}: daily account demotion deferred to seal step"
            )

    if act == SplitAction.VERIFY_LOGON and not state.admin_created:
        return False, "create_admin_account must complete before verify_admin_logon"

    if act == SplitAction.CREATE_ADMIN and not state.vault_saved:
        return False, "generate_vault must complete before create_admin_account"

    if act == SplitAction.VAULT_COPY_CONFIRM:
        if not state.admin_logon_verified:
            return False, "verify_admin_logon must pass before vault off-machine confirmation"

    return True, None


def should_demote_during_account_split(state: AccountSplitState) -> bool:
    """Guided path never demotes daily during account split."""
    return False


def account_split_prerequisites(ledger: InstallLedger) -> tuple[bool, list[str]]:
    problems: list[str] = []
    if not recovery_test_verified(ledger.events):
        problems.append("recovery_test not verified by recovery_test.py")
    if not ledger.is_verified("timelock_calibrate"):
        problems.append("timelock_calibrate not verified")
    return (len(problems) == 0, problems)


def parse_cooling_off_hours(note: str) -> int | None:
    m = re.search(r"hours=(\d+)", note or "")
    if not m:
        return None
    hours = int(m.group(1))
    return hours if hours in (24, 48, 72) else None


def cooling_off_hours_from_ledger(ledger: InstallLedger) -> int:
    for ev in reversed(ledger.events):
        if ev.step == "timelock_calibrate":
            hours = parse_cooling_off_hours(ev.note)
            if hours is not None:
                return hours
    return 48


def microsoft_account_instructions(daily_username: str) -> list[str]:
    return [
        f"Account '{daily_username}' is linked to a Microsoft account.",
        "Microsoft-account admins can reset passwords online — that bypasses the time-lock.",
        f"Valyrian requires a LOCAL override account ('{BINDER_ADMIN_NAME}').",
        "Your daily account may stay elevated until seal; binderadmin holds the vault password.",
        "Do NOT use a Microsoft account as the override admin.",
        f"Type exactly: {MS_ACCOUNT_CONFIRMATION}",
    ]


def account_split_plan(*, daily_is_microsoft: bool) -> list[dict[str, str]]:
    """Human-readable plan shown at step start."""
    plan: list[dict[str, str]] = [
        {"phase": "precheck", "action": "Verify recovery test + time-lock calibration in ledger"},
    ]
    if daily_is_microsoft:
        plan.append({
            "phase": "microsoft_account_gate",
            "action": "Acknowledge local binderadmin requirement (Microsoft account blocked)",
        })
    plan.extend([
        {"phase": "confirm_create_admin", "action": f"Confirm creation of local '{BINDER_ADMIN_NAME}'"},
        {"phase": "generate_vault", "action": "Generate random password + time-lock vault (never displayed)"},
        {"phase": "create_admin_account", "action": f"Create local '{BINDER_ADMIN_NAME}' with vault password"},
        {"phase": "verify_admin_logon", "action": "LogonUser functional check BEFORE any demotion"},
        {"phase": "vault_off_machine_confirm", "action": "Copy vault off-machine; typed confirmation required"},
        {"phase": "complete", "action": f"Record verified (demote daily deferred to seal: {DEMOTE_POLICY})"},
    ])
    return plan


def valid_account_split_evidence(evidence: dict[str, Any] | None) -> bool:
    if not evidence:
        return False
    required = {
        "writer", "admin_name", "admin_logon_verified", "vault_path",
        "demote_policy", "vault_copied_off_machine", "daily_demoted",
    }
    if not required.issubset(evidence.keys()):
        return False
    if evidence.get("writer") != ACCOUNT_SPLIT_WRITER:
        return False
    if evidence.get("admin_name") != BINDER_ADMIN_NAME:
        return False
    if not evidence.get("admin_logon_verified"):
        return False
    if not evidence.get("vault_copied_off_machine"):
        return False
    if evidence.get("daily_demoted") is not False:
        return False
    if evidence.get("demote_policy") != DEMOTE_POLICY:
        return False
    return True


def account_split_verified(events: list) -> bool:
    ev = _latest_event_for_step(events, "account_split")
    if ev is None or ev.status != "verified":
        return False
    if ev.writer != ACCOUNT_SPLIT_WRITER:
        return False
    return valid_account_split_evidence(ev.evidence)
