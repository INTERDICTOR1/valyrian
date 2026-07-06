"""
captive_logic.py — unit W07: captive-portal bootstrap state machine (pure logic).

Windows reports ConstrainedInternetAccess when a captive portal must be satisfied.
During bootstrap, WFP temporarily permits :53 to scoped (RFC1918/link-local/CGNAT)
DHCP DNS servers only. Minimize window; rate-limit abuse.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Connectivity = Literal[
    "None",
    "LocalAccess",
    "ConstrainedInternetAccess",
    "InternetAccess",
]

Phase = Literal["normal", "bootstrap"]

CAPTIVE = "ConstrainedInternetAccess"
INTERNET = "InternetAccess"
LOCAL = "LocalAccess"


@dataclass
class CaptiveConfig:
    debounce_seconds: float = 6.0
    poll_seconds: float = 3.0
    hard_cap_seconds: float = 300.0
    rate_limit_per_24h: int = 6
    cooldown_minutes: float = 10.0
    max_scoped_servers: int = 2


@dataclass
class CaptiveState:
    phase: Phase = "normal"
    bootstrap_started_at: float | None = None
    captive_first_seen_at: float | None = None
    bootstrap_windows: list[float] = field(default_factory=list)
    last_bootstrap_end_at: float | None = None


@dataclass
class CaptiveInputs:
    connectivity: Connectivity
    now: float
    scoped_dns: list[str]
    doh_probe_ok: bool = False


@dataclass
class CaptiveDecision:
    phase: Phase
    add_bootstrap_filters: bool = False
    remove_bootstrap_filters: bool = False
    bootstrap_servers: list[str] = field(default_factory=list)
    log_lines: list[str] = field(default_factory=list)
    poll_seconds: float = 15.0


def filter_scoped_dns_servers(
    servers: list[str],
    *,
    max_servers: int = 2,
    is_scoped=None,
) -> list[str]:
    if is_scoped is None:
        from binderconfig import is_scoped_captive_dns
        is_scoped = is_scoped_captive_dns
    out: list[str] = []
    for s in servers:
        addr = s.strip()
        if not addr or not is_scoped(addr):
            continue
        if addr not in out:
            out.append(addr)
        if len(out) >= max_servers:
            break
    return out


def _windows_in_24h(state: CaptiveState, now: float) -> int:
    return sum(1 for t in state.bootstrap_windows if now - t < 86400.0)


def _rate_limited(state: CaptiveState, cfg: CaptiveConfig, now: float) -> bool:
    if _windows_in_24h(state, now) >= cfg.rate_limit_per_24h:
        return True
    if state.last_bootstrap_end_at is not None:
        if (now - state.last_bootstrap_end_at) < cfg.cooldown_minutes * 60.0:
            return True
    return False


def _should_enter_bootstrap(
    state: CaptiveState,
    cfg: CaptiveConfig,
    inputs: CaptiveInputs,
) -> tuple[bool, str | None]:
    if inputs.doh_probe_ok:
        return False, "doh_ok"
    if inputs.connectivity != CAPTIVE:
        return False, "not_captive"
    if not inputs.scoped_dns:
        return False, "no_scoped_dns"
    if _rate_limited(state, cfg, inputs.now):
        return False, "rate_limit"
    if state.captive_first_seen_at is None:
        return False, "debounce"
    if (inputs.now - state.captive_first_seen_at) < cfg.debounce_seconds:
        return False, "debounce"
    return True, None


def decide_captive(
    state: CaptiveState,
    cfg: CaptiveConfig,
    inputs: CaptiveInputs,
) -> tuple[CaptiveState, CaptiveDecision]:
    """Pure tick: update state and return actions for warden/WFP helper."""
    new_state = CaptiveState(
        phase=state.phase,
        bootstrap_started_at=state.bootstrap_started_at,
        captive_first_seen_at=state.captive_first_seen_at,
        bootstrap_windows=list(state.bootstrap_windows),
        last_bootstrap_end_at=state.last_bootstrap_end_at,
    )
    decision = CaptiveDecision(phase=new_state.phase, poll_seconds=15.0)

    if inputs.connectivity == CAPTIVE:
        if new_state.captive_first_seen_at is None:
            new_state.captive_first_seen_at = inputs.now
    elif inputs.connectivity == INTERNET:
        new_state.captive_first_seen_at = None
    else:
        new_state.captive_first_seen_at = None

    if new_state.phase == "bootstrap":
        decision.poll_seconds = cfg.poll_seconds
        elapsed = inputs.now - (
            new_state.bootstrap_started_at
            if new_state.bootstrap_started_at is not None
            else inputs.now
        )
        teardown = False
        reason = ""
        if inputs.connectivity == INTERNET:
            teardown = True
            reason = "InternetAccess"
        elif elapsed >= cfg.hard_cap_seconds:
            teardown = True
            reason = "hard_cap"
        elif (
            inputs.connectivity not in (CAPTIVE, LOCAL)
            and inputs.connectivity != INTERNET
            and elapsed >= 60.0
        ):
            teardown = True
            reason = "disconnected"

        if teardown:
            duration = elapsed
            new_state.phase = "normal"
            new_state.bootstrap_started_at = None
            new_state.last_bootstrap_end_at = inputs.now
            decision.phase = "normal"
            decision.remove_bootstrap_filters = True
            decision.log_lines.append(
                f"[captive-bootstrap] END duration_sec={duration:.0f} trigger={reason}"
            )
        else:
            decision.phase = "bootstrap"
            decision.bootstrap_servers = filter_scoped_dns_servers(
                inputs.scoped_dns, max_servers=cfg.max_scoped_servers,
            )
        return new_state, decision

    ok, deny = _should_enter_bootstrap(new_state, cfg, inputs)
    if not ok:
        if deny == "rate_limit" and inputs.connectivity == CAPTIVE:
            decision.log_lines.append(
                f"[captive-bootstrap] DENIED rate_limit count_24h="
                f"{_windows_in_24h(new_state, inputs.now)}"
            )
        elif deny == "doh_ok":
            decision.log_lines.append("[captive-bootstrap] SKIPPED doh_ok=true")
        return new_state, decision

    new_state.phase = "bootstrap"
    new_state.bootstrap_started_at = inputs.now
    new_state.bootstrap_windows.append(inputs.now)
    servers = filter_scoped_dns_servers(
        inputs.scoped_dns, max_servers=cfg.max_scoped_servers,
    )
    decision.phase = "bootstrap"
    decision.add_bootstrap_filters = True
    decision.bootstrap_servers = servers
    decision.poll_seconds = cfg.poll_seconds
    decision.log_lines.append(
        "[captive-bootstrap] START reason=ConstrainedInternetAccess "
        f"servers={','.join(servers)}"
    )
    return new_state, decision
