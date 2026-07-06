"""
wfp_spec.py — units W02 + W07 (data half): generate the WFP filter SPEC consumed by
the user-mode C++ filter module (src/wfp/wfp_filters.cpp).

The spec encodes:
  W02: DNS plaintext lockdown, DoT block, global DoH IP block, app blocks
  W07: Families DoH :443 permit + browser app_id :443 blocks (0xF300)
"""

from __future__ import annotations

import ipaddress
import json
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binderconfig as cfg

_GUID_NS = uuid.UUID("b11de400-0000-4000-8000-000000000002")

SUBLAYER_GUID = "{" + str(uuid.uuid5(_GUID_NS, "binder-wfp-sublayer")) + "}"
SUBLAYER_NAME = "Binder WFP Sublayer"

W_BLOCK_BROWSER = 0xF300
W_PERMIT = 0xF000
W_BLOCK = 0x1000


def _guid(name: str) -> str:
    return "{" + str(uuid.uuid5(_GUID_NS, name)) + "}"


def _filter(name, action, *, protocol=None, remote_port=None,
            remote_ip=None, app_id=None, weight=W_BLOCK):
    family = None
    if remote_ip is not None:
        family = "v6" if ipaddress.ip_address(remote_ip).version == 6 else "v4"
    conds = {}
    if protocol:
        conds["protocol"] = protocol
    if remote_port is not None:
        conds["remote_port"] = remote_port
    if remote_ip is not None:
        conds["remote_ip"] = remote_ip
    if app_id is not None:
        conds["app_id"] = app_id
    return {
        "name": name,
        "guid": _guid(name),
        "action": action,
        "weight": weight,
        "family": family,
        "conditions": conds,
        "flags": ["PERSISTENT", "BOOT_TIME"],
    }


def _browser_slug(app_path: str) -> str:
    name = Path(app_path.replace("%ProgramFiles(x86)%", "PF86")
                 .replace("%ProgramFiles%", "PF")).name
    return name.lower().replace(".exe", "").replace(" ", "")


def build_spec(
    approved_resolvers: list[str],
    doh_block_ips: list[str],
    blocked_apps: list[str],
    *,
    doh_permitted: list[str] | None = None,
    browser_block_apps: list[str] | None = None,
    browser_doh_ips: list[str] | None = None,
) -> dict:
    filters: list[dict] = []
    doh_permitted = doh_permitted or []
    browser_block_apps = browser_block_apps or []
    browser_doh_ips = browser_doh_ips or []

    for ip in approved_resolvers:
        for proto in ("udp", "tcp"):
            filters.append(_filter(
                f"permit dns {proto} {ip}", "permit",
                protocol=proto, remote_port=53, remote_ip=ip, weight=W_PERMIT))

    for proto in ("udp", "tcp"):
        filters.append(_filter(
            f"block dns {proto} all", "block",
            protocol=proto, remote_port=53, weight=W_BLOCK))

    filters.append(_filter("block dot tcp 853", "block",
                           protocol="tcp", remote_port=853, weight=W_BLOCK))

    for ip in doh_permitted:
        filters.append(_filter(
            f"permit doh families tcp {ip}", "permit",
            protocol="tcp", remote_port=443, remote_ip=ip, weight=W_PERMIT))

    for app in browser_block_apps:
        slug = _browser_slug(app)
        for ip in browser_doh_ips:
            filters.append(_filter(
                f"block browser doh tcp {ip} {slug}", "block",
                protocol="tcp", remote_port=443, remote_ip=ip,
                app_id=app, weight=W_BLOCK_BROWSER))

    for ip in doh_block_ips:
        filters.append(_filter(
            f"block doh ip {ip}", "block",
            protocol="tcp", remote_port=443, remote_ip=ip, weight=W_BLOCK))

    for app in blocked_apps:
        filters.append(_filter(f"block app {app}", "block",
                               app_id=app, weight=W_BLOCK))

    return {
        "version": 2,
        "sublayer": {"guid": SUBLAYER_GUID, "name": SUBLAYER_NAME,
                     "flags": ["PERSISTENT"]},
        "filters": filters,
    }


def build(config_dir=cfg.DEFAULT_CONFIG_DIR) -> dict:
    approved = cfg.load_approved_resolvers(config_dir)
    doh_block = cfg.load_doh_block_ips(config_dir)
    blocked_apps = _load_blocked_apps(config_dir)
    return build_spec(
        approved,
        doh_block,
        blocked_apps,
        doh_permitted=cfg.load_doh_permitted(config_dir),
        browser_block_apps=cfg.load_doh_browser_block_apps(config_dir),
        browser_doh_ips=cfg.all_doh_ips_for_browser_blocks(config_dir),
    )


def _load_blocked_apps(config_dir) -> list[str]:
    path = Path(config_dir) / "blocked_apps_wfp.txt"
    if not path.exists():
        return []
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def to_flat(spec: dict) -> str:
    def f(v):
        return "*" if v in (None, "") else str(v)
    lines = [f"S|{spec['sublayer']['guid']}|{spec['sublayer']['name']}"]
    for flt in spec["filters"]:
        c = flt["conditions"]
        lines.append("|".join([
            "F", flt["name"], flt["action"], f"{flt['weight']:04x}",
            f(flt["family"]), f(c.get("protocol")), f(c.get("remote_port")),
            f(c.get("remote_ip")), f(c.get("app_id")), flt["guid"],
        ]))
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    args = list(argv[1:])
    config_dir = cfg.DEFAULT_CONFIG_DIR
    if "--config-dir" in args:
        idx = args.index("--config-dir")
        if idx + 1 >= len(args):
            raise SystemExit("wfp_spec.py: --config-dir requires a path")
        config_dir = Path(args[idx + 1])
        args = args[:idx] + args[idx + 2:]
    out_path = Path(args[0]) if args else Path("scratch/wfp_spec.json")
    spec = build(config_dir)
    out_path.write_text(json.dumps(spec, indent=2), encoding="utf-8")
    flat_path = out_path.with_suffix(".txt")
    flat_path.write_text(to_flat(spec), encoding="utf-8")
    print(f"W02/W07 wrote WFP spec -> {out_path} and {flat_path}")
    return 0


W_BOOTSTRAP = 0xF400


def build_bootstrap_spec(dhcp_dns: list[str]) -> dict:
    """Ephemeral captive-portal :53 permits (not merged into main spec on disk)."""
    filters = []
    for ip in dhcp_dns:
        for proto in ("udp", "tcp"):
            filters.append(_filter(
                f"captive permit dns {proto} {ip}", "permit",
                protocol=proto, remote_port=53, remote_ip=ip, weight=W_BOOTSTRAP))
    return {
        "version": 1,
        "sublayer": {"guid": SUBLAYER_GUID, "name": SUBLAYER_NAME, "flags": ["PERSISTENT"]},
        "filters": filters,
    }


def bootstrap_flat(dhcp_dns: list[str]) -> str:
    if not dhcp_dns:
        return ""
    return to_flat(build_bootstrap_spec(dhcp_dns))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
