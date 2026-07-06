"""
firefox_policy_gen.py — Firefox enterprise policy generator (companion to W03).

Closes the Firefox bypass hole: Firefox ships with DNS-over-HTTPS enabled by
default and uses its own resolver, which skips the OS resolver, WFP :53 lock,
and the hosts sinkhole. This generator pins Firefox to the same enforced
blocklist as W03 (config/blocklist_enforced.txt + DoH hostnames) and disables
private browsing.

Policies (Mozilla enterprise / policy-templates):
  * DNSOverHTTPS     - Enabled=false, Locked=true -> OS resolver (WFP/hosts apply)
  * WebsiteFilter    - Block[] match patterns for enforced domains + DoH hosts
  * DisablePrivateBrowsing - true (broad Firefox/ESR support)

Outputs two apply surfaces from the same model (use ONE on a given machine —
Mozilla documents that policies.json is ignored when GPO/registry policy is
already managing Firefox):
  1. policies.json  - for distribution\\policies.json beside firefox.exe
  2. .reg file       - HKLM\\SOFTWARE\\Policies\\Mozilla\\Firefox\\...

WebsiteFilter Block arrays are capped at 1000 entries by Firefox; we emit two
match patterns per domain (*://domain/* and *://*.domain/*), so stay under 500
enforced domains.

Applying is a privileged handed-off step; this module only produces text.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binderconfig as cfg

FIREFOX_KEY = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Mozilla\Firefox"
# Mozilla hard limit per WebsiteFilter array.
WEBSITE_FILTER_CAP = 1000
# Two patterns per domain (apex + subdomains).
PATTERNS_PER_DOMAIN = 2


def domain_to_block_patterns(domain: str) -> list[str]:
    """WebExtension match patterns blocking http/https on apex + subdomains."""
    return [f"*://{domain}/*", f"*://*.{domain}/*"]


def build_policies(blocklist: list[str], doh_hosts: list[str]) -> dict:
    """Return the inner 'policies' object (no wrapper)."""
    domains = sorted(set(blocklist) | set(doh_hosts))
    patterns: list[str] = []
    for domain in domains:
        patterns.extend(domain_to_block_patterns(domain))
    if len(patterns) > WEBSITE_FILTER_CAP:
        raise ValueError(
            f"WebsiteFilter Block would have {len(patterns)} entries; "
            f"Firefox allows {WEBSITE_FILTER_CAP}. "
            f"Reduce enforced blocklist (currently {len(domains)} domains "
            f"x {PATTERNS_PER_DOMAIN} patterns).")
    return {
        "DNSOverHTTPS": {
            "Enabled": False,
            "Locked": True,
        },
        "DisablePrivateBrowsing": True,
        "WebsiteFilter": {
            "Block": patterns,
        },
    }


def build_document(blocklist: list[str], doh_hosts: list[str]) -> dict:
    return {"policies": build_policies(blocklist, doh_hosts)}


def document_to_json(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def _reg_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def document_to_reg(doc: dict) -> str:
    """Map the policies document to Mozilla's Windows GPO registry layout."""
    policies = doc["policies"]
    lines = ["Windows Registry Editor Version 5.00", ""]

    def emit_key(rel: str, values: dict[str, tuple[str, object]]) -> None:
        key = FIREFOX_KEY if not rel else f"{FIREFOX_KEY}\\{rel}"
        lines.append(f"[{key}]")
        for name, (kind, value) in values.items():
            if kind == "sz":
                lines.append(f'"{_reg_escape(name)}"="{_reg_escape(str(value))}"')
            elif kind == "dword":
                lines.append(f'"{_reg_escape(name)}"=dword:{int(value):08x}')
            else:
                raise ValueError(f"unknown reg kind {kind}")
        lines.append("")

    emit_key("", {
        "DisablePrivateBrowsing": ("dword", 1),
    })
    doh = policies["DNSOverHTTPS"]
    emit_key(r"DNSOverHTTPS", {
        "Enabled": ("dword", 0 if not doh["Enabled"] else 1),
        "Locked": ("dword", 1 if doh["Locked"] else 0),
    })
    block = policies["WebsiteFilter"]["Block"]
    block_values = {str(i): ("sz", pat) for i, pat in enumerate(block, start=1)}
    emit_key(r"WebsiteFilter\Block", block_values)
    return "\n".join(lines) + "\n"


def build(config_dir=cfg.DEFAULT_CONFIG_DIR) -> tuple[str, str]:
    blocklist = cfg.load_enforced_blocklist(config_dir)
    _, doh_hosts = cfg.load_doh_endpoints(config_dir)
    doc = build_document(blocklist, doh_hosts)
    return document_to_json(doc), document_to_reg(doc)


def main(argv: list[str]) -> int:
    json_path = Path(argv[1]) if len(argv) > 1 else Path("scratch/firefox_policies.json")
    reg_path = json_path.with_suffix(".reg")
    if len(argv) > 2:
        reg_path = Path(argv[2])
    json_text, reg_text = build()
    json_path.write_text(json_text, encoding="utf-8")
    reg_path.write_text(reg_text, encoding="utf-8")
    doc = json.loads(json_text)
    n_block = len(doc["policies"]["WebsiteFilter"]["Block"])
    n_domains = n_block // PATTERNS_PER_DOMAIN
    print(f"Firefox policy wrote -> {json_path} and {reg_path} "
          f"({n_domains} domains, {n_block} WebsiteFilter patterns)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
