"""
test_captive_logic.py — verification gate for unit W07 captive bootstrap logic.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gen"))
import captive_logic as cl
import binderconfig as cfg


def test_entry_requires_debounced_captive_not_local():
    state = cl.CaptiveState()
    c = cl.CaptiveConfig(debounce_seconds=6.0)
    _, d1 = cl.decide_captive(
        state, c,
        cl.CaptiveInputs("LocalAccess", 0.0, ["192.168.1.1"]),
    )
    assert not d1.add_bootstrap_filters
    state2, d2 = cl.decide_captive(
        state, c,
        cl.CaptiveInputs("ConstrainedInternetAccess", 1.0, ["192.168.1.1"]),
    )
    assert not d2.add_bootstrap_filters
    state3, d3 = cl.decide_captive(
        state2, c,
        cl.CaptiveInputs("ConstrainedInternetAccess", 7.0, ["192.168.1.1"]),
    )
    assert d3.add_bootstrap_filters


def test_teardown_on_first_internet_access():
    state = cl.CaptiveState(
        phase="bootstrap", bootstrap_started_at=100.0, bootstrap_windows=[100.0],
    )
    c = cl.CaptiveConfig()
    new_state, d = cl.decide_captive(
        state, c,
        cl.CaptiveInputs("InternetAccess", 105.0, []),
    )
    assert d.remove_bootstrap_filters
    assert new_state.phase == "normal"


def test_hard_cap_fallback():
    state = cl.CaptiveState(
        phase="bootstrap", bootstrap_started_at=0.0, bootstrap_windows=[0.0],
    )
    c = cl.CaptiveConfig(hard_cap_seconds=300.0)
    new_state, d = cl.decide_captive(
        state, c,
        cl.CaptiveInputs("ConstrainedInternetAccess", 301.0, ["192.168.1.1"]),
    )
    assert d.remove_bootstrap_filters
    assert any("hard_cap" in x for x in d.log_lines)


def test_rate_limit_blocks_seventh_window():
    c = cl.CaptiveConfig(debounce_seconds=0.0, rate_limit_per_24h=6, cooldown_minutes=0.0)
    state = cl.CaptiveState()
    for i in range(6):
        state, d = cl.decide_captive(
            state, c,
            cl.CaptiveInputs("ConstrainedInternetAccess", float(i * 100), ["10.0.0.1"]),
        )
        assert d.add_bootstrap_filters
        state, _ = cl.decide_captive(
            state, c,
            cl.CaptiveInputs("InternetAccess", float(i * 100 + 1), []),
        )
    _, d7 = cl.decide_captive(
        state, c,
        cl.CaptiveInputs("ConstrainedInternetAccess", 700.0, ["10.0.0.1"]),
    )
    assert not d7.add_bootstrap_filters
    assert any("DENIED" in x for x in d7.log_lines)


def test_scoped_dns_rejects_public_resolver():
    assert cfg.is_scoped_captive_dns("192.168.1.1")
    assert cfg.is_scoped_captive_dns("10.0.0.1")
    assert not cfg.is_scoped_captive_dns("8.8.8.8")
    assert not cfg.is_scoped_captive_dns("1.1.1.3")
    scoped = cl.filter_scoped_dns_servers(["8.8.8.8", "192.168.43.1"])
    assert scoped == ["192.168.43.1"]


def test_doh_ok_skips_bootstrap():
    state = cl.CaptiveState()
    c = cl.CaptiveConfig(debounce_seconds=0.0)
    state.captive_first_seen_at = 0.0
    _, d = cl.decide_captive(
        state, c,
        cl.CaptiveInputs(
            "ConstrainedInternetAccess", 10.0, ["192.168.1.1"], doh_probe_ok=True,
        ),
    )
    assert not d.add_bootstrap_filters


if __name__ == "__main__":
    test_entry_requires_debounced_captive_not_local()
    print("ok: entry only on debounced ConstrainedInternetAccess")
    test_teardown_on_first_internet_access()
    print("ok: teardown on first InternetAccess")
    test_hard_cap_fallback()
    print("ok: hard-cap fallback")
    test_rate_limit_blocks_seventh_window()
    print("ok: rate limit enforced")
    test_scoped_dns_rejects_public_resolver()
    print("ok: scoped DNS rejects public resolvers")
    test_doh_ok_skips_bootstrap()
    print("ok: doh_ok skips bootstrap")
    print("captive logic gate: PASS")
