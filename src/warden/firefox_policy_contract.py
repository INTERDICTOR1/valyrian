"""
firefox_policy_contract.py — shared Firefox policy drift contract.

The generator (firefox_policy_gen.py) and the warden heal loop agree on this
shape: DNSOverHTTPS must be disabled and locked so Firefox uses the OS resolver
(WFP + hosts apply), and private browsing must be off.
"""

from __future__ import annotations


def doh_locked_off(doc: dict) -> bool:
    policies = doc.get("policies", {})
    doh = policies.get("DNSOverHTTPS", {})
    return (
        doh.get("Enabled") is False
        and doh.get("Locked") is True
        and policies.get("DisablePrivateBrowsing") is True
    )
