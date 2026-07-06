"""
test_warden_dns_heal.py — offline gate for W07 Families DoH contract logic.

Run: python windows/warden/test_warden_dns_heal.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import warden_dns_heal as wdh


def test_families_template_required_not_windows_default():
    expected = wdh.default_families_expected()
    observed = wdh.DnsObserved(
        server_addresses=wdh.FAMILIES_DNS_SERVERS,
        doh_by_server={
            "1.1.1.3": ("https://cloudflare-dns.com/dns-query", False),
            "1.0.0.3": ("https://cloudflare-dns.com/dns-query", False),
        },
        doh_permitted_ips=(),
    )
    problems = wdh.families_doh_problems(expected, observed)
    assert problems
    assert any("1.1.1.3" in p and "Families" in p for p in problems)


def test_missing_families_template_detected():
    expected = wdh.default_families_expected()
    observed = wdh.DnsObserved(
        server_addresses=wdh.FAMILIES_DNS_SERVERS,
        doh_by_server={},
        doh_permitted_ips=(),
    )
    problems = wdh.families_doh_problems(expected, observed)
    assert any("not registered" in p for p in problems)


def test_valid_families_registration():
    expected = wdh.default_families_expected(doh_permitted_ips=("1.1.1.1",))
    observed = wdh.DnsObserved(
        server_addresses=wdh.FAMILIES_DNS_SERVERS,
        doh_by_server={
            srv: (wdh.FAMILIES_DOH_TEMPLATE, False) for srv in wdh.FAMILIES_DNS_SERVERS
        },
        doh_permitted_ips=("1.1.1.1",),
    )
    assert wdh.dns_config_matches(expected, observed)


if __name__ == "__main__":
    test_families_template_required_not_windows_default()
    print("ok: Windows default DoH template rejected")
    test_missing_families_template_detected()
    print("ok: missing Families template detected")
    test_valid_families_registration()
    print("ok: valid Families registration accepted")
    print("warden_dns_heal gate: PASS")
