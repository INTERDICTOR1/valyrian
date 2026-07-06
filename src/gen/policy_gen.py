"""
policy_gen.py — unit W03: HKLM browser-policy generator (Chrome + Edge).

Emits a Windows .reg file (and an in-memory model the tests assert on) that pins
the managed-browser policies which make the blocklist hard to slip:

  * URLBlocklist          - one entry per blocked domain (+ DoH hostnames). The
                            Chromium filter form "example.com" matches the domain
                            and every subdomain, all schemes -> subdomain-proof.
  * DnsOverHttpsMode       - "off": browser uses the OS resolver (plain DNS), so
                            the families DNS + WFP port-53 lock apply — same idea
                            as Firefox DoH disabled.
  * BuiltInDnsClientEnabled- 0: no built-in Chromium DNS client; OS resolver only.
  * Incognito disabled     - Chrome IncognitoModeAvailability=1,
                            Edge InPrivateModeAvailability=1 (no clean-slate window
                            that dodges history-based friction).

Writes are SET-TO-TARGET (the .reg assigns exact values), never appended, so
importing twice is idempotent. Applying (reg import / Set-ItemProperty under
HKLM) is the privileged handed-off step; this module only produces text.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binderconfig as cfg

CHROME_KEY = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome"
EDGE_KEY = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge"


def build_model(blocklist: list[str], doh_hosts: list[str],
                doh_template: str = "") -> dict:
    """Return {regkey: {valuename: ("sz"|"dword", value)}} for both browsers."""
    patterns = sorted(set(blocklist) | set(doh_hosts))

    def browser(incognito_value_name: str) -> dict:
        values: dict[str, tuple[str, object]] = {
            "DnsOverHttpsMode": ("sz", "off"),
            "BuiltInDnsClientEnabled": ("dword", 0),
            incognito_value_name: ("dword", 1),  # 1 == disabled for both
        }
        if doh_template:
            values["DnsOverHttpsTemplates"] = ("sz", doh_template)
        return values

    return {
        CHROME_KEY: browser("IncognitoModeAvailability"),
        EDGE_KEY: browser("InPrivateModeAvailability"),
        CHROME_KEY + r"\URLBlocklist": _blocklist_subkey(patterns),
        EDGE_KEY + r"\URLBlocklist": _blocklist_subkey(patterns),
    }


def _blocklist_subkey(patterns: list[str]) -> dict:
    # Chromium URLBlocklist is a numbered list: "1","2",... starting at 1.
    return {str(i): ("sz", pat) for i, pat in enumerate(patterns, start=1)}


def _reg_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def model_to_reg(model: dict) -> str:
    out = ["Windows Registry Editor Version 5.00", ""]
    for key in model:  # dict preserves insertion order -> deterministic
        out.append(f"[{key}]")
        for name, (kind, value) in model[key].items():
            if kind == "sz":
                out.append(f'"{_reg_escape(name)}"="{_reg_escape(str(value))}"')
            elif kind == "dword":
                out.append(f'"{_reg_escape(name)}"=dword:{int(value):08x}')
            else:
                raise ValueError(f"unknown kind {kind}")
        out.append("")
    return "\n".join(out) + "\n"


def build(config_dir=cfg.DEFAULT_CONFIG_DIR) -> str:
    blocklist = cfg.load_enforced_blocklist(config_dir)
    _, doh_hosts = cfg.load_doh_endpoints(config_dir)
    return model_to_reg(build_model(blocklist, doh_hosts))


def main(argv: list[str]) -> int:
    out_path = Path(argv[1]) if len(argv) > 1 else Path("scratch/browser_policy.reg")
    out_path.write_text(build(), encoding="utf-8")
    print(f"W03 wrote browser policy -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
