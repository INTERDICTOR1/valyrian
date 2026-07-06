"""
heal_logic.py — unit W06 (logic half): heal-loop + watchdog decision rules.

Two pure, side-effect-free decision functions that the C++ warden + guardian
implement. Testing them here PROVES the control logic without compiling or
installing the two SYSTEM services (those are the handed-off live-Windows gates).

1) Heal decision (per enforcement layer):
     intact            -> "ok"
     drifted & enforce -> "reapply"
     drifted & observe -> "observe-log"   (dry-run: log intended heal, do nothing)

   plus a backoff so a layer that keeps failing to re-apply is retried with
   increasing delay instead of hot-looping (anti-thrash).

2) Watchdog pairing (two mutually-respawning processes):
     peer dead  -> "respawn-peer"
     peer alive -> "ok"
   Both the warden and the guardian run this against each other, so killing one
   gets it restarted by the other. Neither can be the single point of failure.
"""

from __future__ import annotations

LAYERS = ("wfp", "firefox_policy", "browser_policy", "applocker", "hosts")


def decide_layer(intact: bool, enforce: bool) -> str:
    if intact:
        return "ok"
    return "reapply" if enforce else "observe-log"


def decide_heal(layer_states: dict[str, bool], enforce: bool) -> dict[str, str]:
    """layer_states: {layer_name: is_intact}. Returns {layer_name: action}."""
    return {name: decide_layer(intact, enforce)
            for name, intact in layer_states.items()}


def backoff_seconds(consecutive_failures: int, base: int = 15,
                    cap: int = 900) -> int:
    """Exponential backoff for a layer whose re-apply keeps failing. 0 failures
    -> base interval; each failure doubles up to `cap`."""
    if consecutive_failures <= 0:
        return base
    return min(cap, base * (2 ** consecutive_failures))


def watchdog_action(peer_alive: bool) -> str:
    return "ok" if peer_alive else "respawn-peer"
