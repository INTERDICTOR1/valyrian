"""
warden_dns_heal.py — W07 DNS/DoH drift detection (pure logic for warden heal).
"""

from __future__ import annotations

from dataclasses import dataclass

FAMILIES_DOH_TEMPLATE = "https://family.cloudflare-dns.com/dns-query"
FAMILIES_DNS_SERVERS: tuple[str, ...] = (
    "1.1.1.3",
    "1.0.0.3",
    "2606:4700:4700::1113",
    "2606:4700:4700::1003",
)
FAMILIES_DOH_SERVERS_V4: tuple[str, ...] = ("1.1.1.3", "1.0.0.3")


@dataclass(frozen=True)
class DnsExpected:
    server_addresses: tuple[str, ...]
    doh_template: str
    doh_servers: tuple[str, ...]
    allow_fallback_udp: bool = False
    doh_permitted_ips: tuple[str, ...] = ()


@dataclass(frozen=True)
class DnsObserved:
    server_addresses: tuple[str, ...]
    doh_by_server: dict[str, tuple[str, bool]]  # server -> (template, allow_udp)
    doh_permitted_ips: tuple[str, ...]


def default_families_expected(
    doh_permitted_ips: tuple[str, ...] = (),
) -> DnsExpected:
    return DnsExpected(
        server_addresses=FAMILIES_DNS_SERVERS,
        doh_template=FAMILIES_DOH_TEMPLATE,
        doh_servers=FAMILIES_DNS_SERVERS,
        allow_fallback_udp=False,
        doh_permitted_ips=doh_permitted_ips,
    )


def families_doh_problems(
    expected: DnsExpected,
    observed: DnsObserved,
) -> list[str]:
    """Human-readable drift reasons (installer gate + warden heal)."""
    problems: list[str] = []
    missing = set(expected.server_addresses) - set(observed.server_addresses)
    if missing:
        problems.append(
            "interface DNS missing Families resolvers: "
            + ", ".join(sorted(missing))
        )
    for srv in expected.doh_servers:
        tpl, udp = observed.doh_by_server.get(srv, ("", True))
        if not tpl:
            problems.append(f"{srv}: Families DoH template not registered")
            continue
        if tpl != expected.doh_template:
            problems.append(
                f"{srv}: DoH template {tpl!r} != Families {expected.doh_template!r} "
                "(Windows default non-filtering template is not acceptable)"
            )
        if udp != expected.allow_fallback_udp:
            problems.append(
                f"{srv}: AllowFallbackToUdp={udp} (required {expected.allow_fallback_udp})"
            )
    if set(expected.doh_permitted_ips) != set(observed.doh_permitted_ips):
        problems.append("doh_permitted.txt IP set drift")
    return problems


def dns_config_matches(expected: DnsExpected, observed: DnsObserved) -> bool:
    return not families_doh_problems(expected, observed)


def plan_dns_heal(*, drift: bool, enforce: bool) -> str:
    if not drift:
        return "ok"
    return "reapply" if enforce else "observe-log"
