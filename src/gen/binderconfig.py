"""
binderconfig.py — shared config loader for all Phase-A generators.

Every enforcement layer reads from the SAME source-of-truth files in config/ so
the layers can never silently disagree about what is blocked. Pure stdlib so the
generators run on a bare Python with no third-party deps.

Loaders are tolerant: comments (#), blank lines, and surrounding whitespace are
stripped; entries are de-duplicated and returned in a stable, sorted order so the
generated artifacts are byte-deterministic (important for output_hash in the
ledger and for idempotent re-application).
"""

from __future__ import annotations

import ipaddress
from pathlib import Path

# config/ lives at the repo root, two levels up from src/gen/.
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_DIR = REPO_ROOT / "config"


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def load_blocklist(config_dir: Path | str = DEFAULT_CONFIG_DIR) -> list[str]:
    """Return the sorted, de-duplicated full blocklist record (upstream merge)."""
    return _load_domain_file(Path(config_dir) / "blocklist.txt")


def load_enforced_blocklist(config_dir: Path | str = DEFAULT_CONFIG_DIR) -> list[str]:
    """Return the sorted enforced subset used by hosts + browser policy layers."""
    return _load_domain_file(Path(config_dir) / "blocklist_enforced.txt")


def _load_domain_file(path: Path) -> list[str]:
    lines = _read_lines(path)
    domains = {normalize_domain(d) for d in lines}
    return sorted(domains)


def load_doh_endpoints(config_dir: Path | str = DEFAULT_CONFIG_DIR
                       ) -> tuple[list[str], list[str]]:
    """Return (ip_literals, hostnames) of DNS/DoH endpoints to block."""
    ips: set[str] = set()
    hosts: set[str] = set()
    for line in _read_lines(Path(config_dir) / "doh_endpoints.txt"):
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        kind, value = parts[0].lower(), parts[1].strip()
        if kind == "ip":
            ips.add(str(ipaddress.ip_address(value)))   # validates + canonicalizes
        elif kind == "host":
            hosts.add(normalize_domain(value))
    return sorted(ips, key=_ip_sort_key), sorted(hosts)


def _ip_sort_key(addr: str) -> tuple:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    return (ip.version, ip.packed)


def load_approved_resolvers(config_dir: Path | str = DEFAULT_CONFIG_DIR
                            ) -> list[str]:
    """Return the IPs allowed outbound on port 53 (everything else is dropped)."""
    ips: set[str] = set()
    for line in _read_lines(Path(config_dir) / "approved_resolvers.txt"):
        ips.add(str(ipaddress.ip_address(line)))
    return sorted(ips, key=_ip_sort_key)


def load_doh_permitted(config_dir: Path | str = DEFAULT_CONFIG_DIR) -> list[str]:
    """Return IPs permitted on :443 for OS Families DoH (W07)."""
    ips: set[str] = set()
    for line in _read_lines(Path(config_dir) / "doh_permitted.txt"):
        ips.add(str(ipaddress.ip_address(line)))
    return sorted(ips, key=_ip_sort_key)


def load_doh_browser_block_apps(config_dir: Path | str = DEFAULT_CONFIG_DIR
                               ) -> list[str]:
    """Return browser exe paths for app-scoped DoH :443 blocks."""
    return _read_lines(Path(config_dir) / "doh_browser_block_apps.txt")


def load_doh_block_ips(config_dir: Path | str = DEFAULT_CONFIG_DIR) -> list[str]:
    """DoH IPs to block globally on :443, minus doh_permitted (W07)."""
    block_ips, _ = load_doh_endpoints(config_dir)
    permitted = set(load_doh_permitted(config_dir))
    return [ip for ip in block_ips if ip not in permitted]


def all_doh_ips_for_browser_blocks(config_dir: Path | str = DEFAULT_CONFIG_DIR
                                  ) -> list[str]:
    """Union of permitted + blocked DoH IPs — browsers blocked on all of them."""
    block_ips, _ = load_doh_endpoints(config_dir)
    permitted = load_doh_permitted(config_dir)
    return sorted(set(block_ips) | set(permitted), key=_ip_sort_key)


def is_scoped_captive_dns(addr: str) -> bool:
    """True if addr may receive captive-bootstrap :53 permits (RFC1918/link-local/CGNAT)."""
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if ip.is_loopback:
        return False
    if ip.is_link_local:
        return True
    if ip.version == 4:
        o = int(ip)
        if (o & 0xFF000000) == 0x0A000000:  # 10/8
            return True
        if (o & 0xFFF00000) == 0xAC100000:  # 172.16/12
            return True
        if (o & 0xFFFF0000) == 0xC0A80000:  # 192.168/16
            return True
        if (o & 0xFFC00000) == 0x64400000:  # 100.64/10 CGNAT
            return True
    return False


def normalize_domain(domain: str) -> str:
    """Lowercase, strip scheme/path/leading dots/www. so the blocklist is about
    the registrable domain, not a URL."""
    d = domain.strip().lower()
    for scheme in ("https://", "http://"):
        if d.startswith(scheme):
            d = d[len(scheme):]
    d = d.split("/", 1)[0]          # drop any path
    d = d.split(":", 1)[0]          # drop any :port
    d = d.lstrip(".")
    if d.startswith("www."):
        d = d[4:]
    return d
