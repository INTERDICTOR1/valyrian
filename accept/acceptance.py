"""
acceptance.py — unit X01: the acceptance-suite harness.

One check per Phase-2 bypass vector. Each vector emits pass/fail plus a sha256 of
its evidence, in a ledger-ready shape (the manifest's ACC_W / ACC_A suites).

Two kinds of vector:
  * OFFLINE — provable against the generated artifacts / logic WITHOUT a device.
              These run here and now and cross-check that every enforcement layer
              actually agrees with config/blocklist.txt (the whole point: a domain
              that's blocked in one layer but missing from another is a hole).
  * LIVE    — can only be proven on the sealed machine / provisioned phone. The
              harness does NOT fake these; it prints the exact manual command and
              marks them "pending-live" so a human runs them at H90 / post-H05.

Usage:
  python accept/acceptance.py                 # run offline vectors, print report
  python accept/acceptance.py --emit FILE     # also write JSON results to FILE
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src" / "gen"))
sys.path.insert(0, str(REPO / "src" / "warden"))
sys.path.insert(0, str(REPO / "android"))

import binderconfig as cfg
import hosts_gen, policy_gen, wfp_spec, applocker_gen, firefox_policy_gen
import warden_config
import dns_sinkhole
from firefox_policy_contract import doh_locked_off


@dataclass
class Result:
    id: str
    suite: str
    kind: str               # "offline" | "live"
    status: str             # "pass" | "fail" | "pending-live"
    evidence: str
    evidence_hash: str = ""
    command: str = ""       # for live vectors: exactly what the human runs

    def __post_init__(self):
        self.evidence_hash = hashlib.sha256(self.evidence.encode()).hexdigest()[:16]


_VECTORS = []


def vector(id, suite, kind):
    def deco(fn):
        _VECTORS.append((id, suite, kind, fn))
        return fn
    return deco


# ---------------------------------------------------------------------------
# ACC_W — Windows offline cross-layer vectors
# ---------------------------------------------------------------------------

@vector("W-hosts-covers-blocklist", "ACC_W", "offline")
def _w_hosts(_):
    block = hosts_gen.build()
    missing = [d for d in cfg.load_enforced_blocklist()
               if f"{hosts_gen.SINK_V4}\t{d}" not in block]
    ok = not missing
    return ok, f"hosts sinkhole missing={missing}"


@vector("W-policy-covers-blocklist", "ACC_W", "offline")
def _w_policy(_):
    model = policy_gen.build_model(cfg.load_enforced_blocklist(), [])
    sub = model[policy_gen.CHROME_KEY + r"\URLBlocklist"]
    blocked = {v for _, v in sub.values()}
    missing = [d for d in cfg.load_enforced_blocklist() if d not in blocked]
    return (not missing), f"URLBlocklist missing={missing}"


@vector("W-firefox-doh-locked-off", "ACC_W", "offline")
def _w_firefox_doh(_):
    blocklist = cfg.load_enforced_blocklist()
    _, doh_hosts = cfg.load_doh_endpoints()
    doc = firefox_policy_gen.build_document(blocklist, doh_hosts)
    doh = doc["policies"]["DNSOverHTTPS"]
    ok = doh_locked_off(doc)
    return ok, (f"firefox DNSOverHTTPS Enabled={doh['Enabled']} "
                f"Locked={doh['Locked']} DisablePrivateBrowsing="
                f"{doc['policies']['DisablePrivateBrowsing']}")


@vector("W-wfp-dns-locked", "ACC_W", "offline")
def _w_wfp(_):
    spec = wfp_spec.build()
    ports = {f["conditions"].get("remote_port") for f in spec["filters"]
             if f["action"] == "block"}
    ok = 53 in ports and 853 in ports
    return ok, f"wfp blocked ports={sorted(p for p in ports if p)}"


@vector("W07-families-doh-permit", "ACC_W", "offline")
def _w07_permit(_):
    spec = wfp_spec.build()
    permits = [f for f in spec["filters"]
               if f["action"] == "permit" and f["conditions"].get("remote_port") == 443]
    ok = len(permits) >= 2
    return ok, f"families :443 permits={len(permits)}"


@vector("W07-browser-doh-blocked", "ACC_W", "offline")
def _w07_browser(_):
    spec = wfp_spec.build()
    blocks = [f for f in spec["filters"]
              if f["action"] == "block"
              and f["conditions"].get("remote_port") == 443
              and f["conditions"].get("app_id")]
    permits = [f for f in spec["filters"]
               if f["action"] == "permit" and f["conditions"].get("remote_port") == 443]
    ok = blocks and min(b["weight"] for b in blocks) > max(p["weight"] for p in permits)
    return ok, f"browser :443 blocks={len(blocks)} weight_ok={ok}"


@vector("W07-8888-still-blocked", "ACC_W", "offline")
def _w07_8888(_):
    spec = wfp_spec.build()
    blocked = any(
        f["action"] == "block"
        and f["conditions"].get("remote_ip") == "8.8.8.8"
        and f["conditions"].get("remote_port") == 443
        and not f["conditions"].get("app_id")
        for f in spec["filters"]
    )
    return blocked, "8.8.8.8 :443 global block present"


@vector("W07-captive-scoped-dns", "ACC_W", "offline")
def _w07_scoped(_):
    import captive_logic as cl
    import binderconfig as cfg
    ok = (
        cfg.is_scoped_captive_dns("192.168.1.1")
        and not cfg.is_scoped_captive_dns("8.8.8.8")
        and cl.filter_scoped_dns_servers(["8.8.8.8", "10.0.0.1"]) == ["10.0.0.1"]
    )
    return ok, "scoped DNS helper rejects public resolvers"


@vector("W-applocker-denies-dropzones", "ACC_W", "offline")
def _w_applocker(_):
    xml = applocker_gen.build()
    need = [r"Downloads", r"AppData\Local", r"Windows\Temp"]
    missing = [n for n in need if n not in xml]
    return (not missing), f"applocker deny missing={missing}"


@vector("W-warden-dryrun-default", "ACC_W", "offline")
def _w_warden(_):
    c = warden_config.load(REPO / "config" / "warden.json")
    ok = warden_config.is_dry_run(c, seal=False)
    return ok, f"warden pre-seal mode={warden_config.effective_mode(c, seal=False)}"


@vector("W-reach-blocked-site", "ACC_W", "live")
def _w_live_reach(_):
    return None, ("on the SEALED laptop, in the approved browser, load "
                  "https://youtube.com -> must fail to resolve/connect")


@vector("W-doh-bypass-blocked", "ACC_W", "live")
def _w_live_doh(_):
    return None, ("set the browser to a custom DoH provider (1.1.1.1) and load a "
                  "blocked site -> must still fail (WFP browser :443 block on DoH IP)")


@vector("W-hotspot-doh-regression", "ACC_W", "live")
def _w_live_hotspot(_):
    return None, ("on phone hotspot with outbound :53 blocked: nslookup via 8.8.8.8 "
                  "must FAIL; browsing must work via Families DoH; blocked site must fail")


@vector("W-captive-portal-sim", "ACC_W", "live")
def _w_live_captive(_):
    return None, ("simulate captive portal (DHCP DNS only, ConstrainedInternetAccess): "
                  "portal login completes; warden.log shows bootstrap START/END; "
                  "after InternetAccess, nslookup via DHCP DNS to blocked domain fails again")


@vector("W-nslookup-8888-fails", "ACC_W", "live")
def _w_live_8888(_):
    return None, ("nslookup example.com 8.8.8.8 -> must FAIL (WFP blocks non-approved :53)")


@vector("W-families-resolution-works", "ACC_W", "live")
def _w_live_families(_):
    return None, ("nslookup known-good domain (no server override) -> must resolve; "
                  "nslookup blocked example domain (e.g. twitter.com) -> 0.0.0.0 or fail")


@vector("W-download-portable-browser", "ACC_W", "live")
def _w_live_dl(_):
    return None, ("download a portable browser to Downloads and run it -> "
                  "AppLocker (Enabled at seal) must block execution")


# ---------------------------------------------------------------------------
# ACC_A — Android offline + live vectors
# ---------------------------------------------------------------------------

@vector("A-sinkhole-blocks-all", "ACC_A", "offline")
def _a_sink(_):
    bs = dns_sinkhole.load_blockset()
    import struct
    def q(name):
        h = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
        body = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) \
            + b"\x00" + struct.pack(">HH", 1, 1)
        return h + body
    failed = [d for d in cfg.load_blocklist()
              if dns_sinkhole.decide(q(d), bs)[0] != "block"]
    return (not failed), f"sinkhole failed={failed}"


@vector("A-provision-debug-last", "ACC_A", "offline")
def _a_provision(_):
    t = (REPO / "android" / "provision.sh").read_text(encoding="utf-8")
    ok = t.rfind("APPLY_DEBUG_LOCKDOWN") == max(
        t.rfind("APPLY_DEBUG_LOCKDOWN"), t.rfind("APPLY_EARLY"),
        t.rfind("set-device-owner"))
    return ok, "debugging lockdown scheduled last"


@vector("A-dpc-restrictions-present", "ACC_A", "offline")
def _a_dpc(_):
    src = (REPO / "android" / "dpc" / "src" / "main" / "kotlin" / "com" /
           "binder" / "dpc" / "PolicyManager.kt").read_text(encoding="utf-8")
    need = ["DISALLOW_CONFIG_PRIVATE_DNS", "setUninstallBlocked",
            "setAlwaysOnVpnPackage", "setApplicationHidden"]
    missing = [n for n in need if n not in src]
    return (not missing), f"dpc restrictions missing={missing}"


@vector("A-blocked-site-on-phone", "ACC_A", "live")
def _a_live(_):
    return None, ("on the provisioned phone (all browsers), load a blocked domain "
                  "-> NXDOMAIN; toggling Private DNS must be disallowed")


# ---------------------------------------------------------------------------

def run(only_offline: bool = True) -> list[Result]:
    results: list[Result] = []
    for id, suite, kind, fn in _VECTORS:
        if kind == "live":
            _, cmd = fn(None)
            results.append(Result(id, suite, kind, "pending-live",
                                  "requires device", command=cmd))
            continue
        ok, evidence = fn(None)
        results.append(Result(id, suite, kind, "pass" if ok else "fail", evidence))
    return results


def report(results: list[Result]) -> str:
    lines = []
    for r in results:
        tag = {"pass": "PASS", "fail": "FAIL",
               "pending-live": "LIVE"}[r.status]
        lines.append(f"[{tag}] {r.suite} {r.id}  {r.evidence}"
                     + (f"\n        -> {r.command}" if r.command else ""))
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    results = run()
    print(report(results))
    if "--emit" in argv:
        out = Path(argv[argv.index("--emit") + 1])
        out.write_text(json.dumps([asdict(r) for r in results], indent=2))
        print(f"\nwrote results -> {out}")
    failed = [r for r in results if r.status == "fail"]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
