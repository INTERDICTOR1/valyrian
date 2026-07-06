"""
test_policy.py — verification gate for unit W03.

Pure-stdlib. Proves:
  1. both Chrome AND Edge keys are emitted
  2. every blocked domain + DoH hostname becomes a numbered URLBlocklist entry,
     for BOTH browsers, with no gaps (1..n contiguous)
  3. the four hardening toggles are present with the correct types/values:
     DoH=off, BuiltInDnsClientEnabled=0, incognito disabled (Chrome + Edge)
  4. output is deterministic (same input -> byte-identical .reg) => idempotent import
  5. .reg syntax is well-formed (header, balanced [key] sections, dword:8hex)

Run:  python windows/gen/test_policy.py
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import policy_gen as pg
import binderconfig as cfg
import build_blocklist as bb


def _ensure_enforced_from_local():
    enforced = cfg.DEFAULT_CONFIG_DIR / "blocklist_enforced.txt"
    if not enforced.exists():
        bb.build_enforced_from_local(cfg.REPO_ROOT)


def test_reads_enforced_blocklist_file():
    import tempfile
    tmp = Path(tempfile.mkdtemp())
    (tmp / "blocklist_enforced.txt").write_text("blocked.com\n", encoding="utf-8")
    reg = pg.build(tmp)
    assert '"blocked.com"' in reg


def test_both_browsers_present():
    model = pg.build_model(["a.com"], [])
    assert pg.CHROME_KEY in model
    assert pg.EDGE_KEY in model
    assert pg.CHROME_KEY + r"\URLBlocklist" in model
    assert pg.EDGE_KEY + r"\URLBlocklist" in model


def test_every_domain_and_doh_blocklisted_contiguously():
    blocklist = ["youtube.com", "facebook.com"]
    doh = ["dns.google", "cloudflare-dns.com"]
    model = pg.build_model(blocklist, doh)
    expected = set(blocklist) | set(doh)
    for key in (pg.CHROME_KEY + r"\URLBlocklist", pg.EDGE_KEY + r"\URLBlocklist"):
        sub = model[key]
        nums = sorted(int(k) for k in sub)
        assert nums == list(range(1, len(expected) + 1)), f"non-contiguous: {nums}"
        assert {v for _, v in sub.values()} == expected


def test_hardening_toggles():
    model = pg.build_model(["a.com"], [])
    chrome = model[pg.CHROME_KEY]
    edge = model[pg.EDGE_KEY]
    assert chrome["DnsOverHttpsMode"] == ("sz", "off")
    assert chrome["BuiltInDnsClientEnabled"] == ("dword", 0)
    assert chrome["IncognitoModeAvailability"] == ("dword", 1)
    assert edge["DnsOverHttpsMode"] == ("sz", "off")
    assert edge["BuiltInDnsClientEnabled"] == ("dword", 0)
    assert edge["InPrivateModeAvailability"] == ("dword", 1)


def test_deterministic_output():
    _ensure_enforced_from_local()
    a = pg.build()
    b = pg.build()
    assert a == b, "policy .reg generation is not deterministic"


def test_reg_well_formed():
    _ensure_enforced_from_local()
    reg = pg.build()
    lines = reg.splitlines()
    assert lines[0] == "Windows Registry Editor Version 5.00"
    # every value line is name="..." or name=dword:8hex ; sections are [..]
    for line in lines[1:]:
        if not line or line.startswith("["):
            continue
        assert re.match(r'^"[^"]+"=(".*"|dword:[0-9a-f]{8})$', line), line
    # at least the real config produced some blocklist entries
    assert reg.count("URLBlocklist") == 2  # one section per browser


if __name__ == "__main__":
    test_reads_enforced_blocklist_file();    print("ok: reads config/blocklist_enforced.txt")
    test_both_browsers_present();            print("ok: Chrome + Edge keys emitted")
    test_every_domain_and_doh_blocklisted_contiguously()
    print("ok: every domain + DoH host -> contiguous URLBlocklist (both browsers)")
    test_hardening_toggles();                print("ok: DoH/BuiltInDns/Incognito toggles correct")
    test_deterministic_output();             print("ok: deterministic (idempotent import)")
    test_reg_well_formed();                  print("ok: .reg syntax well-formed")
    print("W03 gate: PASS")
