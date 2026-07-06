"""
test_firefox_policy.py — offline gate for Firefox enterprise policy generator.

Pure-stdlib. Proves:
  1. DNSOverHTTPS disabled + locked (forces OS resolver)
  2. DisablePrivateBrowsing enabled
  3. every enforced domain + DoH hostname -> WebsiteFilter Block patterns
  4. WebsiteFilter stays within Firefox's 1000-entry cap
  5. JSON + .reg outputs are deterministic and well-formed

Run:  python windows/gen/test_firefox_policy.py
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "warden"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import firefox_policy_gen as fp
import binderconfig as cfg
import build_blocklist as bb
from firefox_policy_contract import doh_locked_off


def _ensure_enforced_from_local():
    enforced = cfg.DEFAULT_CONFIG_DIR / "blocklist_enforced.txt"
    if not enforced.exists():
        bb.build_enforced_from_local(cfg.REPO_ROOT)


def test_doh_disabled_and_locked():
    doc = fp.build_document(["a.com"], [])
    assert doh_locked_off(doc)


def test_private_browsing_disabled():
    doc = fp.build_document(["a.com"], [])
    assert doc["policies"]["DisablePrivateBrowsing"] is True


def test_website_filter_patterns():
    blocklist = ["youtube.com", "facebook.com"]
    doh = ["dns.google"]
    doc = fp.build_document(blocklist, doh)
    patterns = doc["policies"]["WebsiteFilter"]["Block"]
    expected = []
    for domain in sorted(set(blocklist) | set(doh)):
        expected.extend(fp.domain_to_block_patterns(domain))
    assert patterns == expected


def test_cap_guard():
    # 501 domains * 2 patterns = 1002 > cap
    domains = [f"d{i}.example.com" for i in range(501)]
    try:
        fp.build_document(domains, [])
        raise AssertionError("expected ValueError over WebsiteFilter cap")
    except ValueError as e:
        assert "1000" in str(e)


def test_reads_enforced_blocklist_file():
    tmp = Path(tempfile.mkdtemp())
    (tmp / "blocklist_enforced.txt").write_text("blocked.com\n", encoding="utf-8")
    json_text, _ = fp.build(tmp)
    doc = json.loads(json_text)
    block = doc["policies"]["WebsiteFilter"]["Block"]
    assert "*://blocked.com/*" in block
    assert "*://*.blocked.com/*" in block


def test_reg_maps_gpo_layout():
    doc = fp.build_document(["a.com"], ["dns.google"])
    reg = fp.document_to_reg(doc)
    assert r"[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Mozilla\Firefox]" in reg
    assert r"[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS]" in reg
    assert r"[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Block]" in reg
    assert '"DisablePrivateBrowsing"=dword:00000001' in reg
    assert '"Enabled"=dword:00000000' in reg
    assert '"Locked"=dword:00000001' in reg
    assert '"*://a.com/*"' in reg


def test_deterministic_output():
    _ensure_enforced_from_local()
    a_json, a_reg = fp.build()
    b_json, b_reg = fp.build()
    assert a_json == b_json
    assert a_reg == b_reg


def test_json_well_formed():
    _ensure_enforced_from_local()
    json_text, _ = fp.build()
    doc = json.loads(json_text)
    assert "policies" in doc
    assert doc["policies"]["WebsiteFilter"]["Block"]
    n = len(doc["policies"]["WebsiteFilter"]["Block"])
    assert n <= fp.WEBSITE_FILTER_CAP


if __name__ == "__main__":
    test_doh_disabled_and_locked();          print("ok: DNSOverHTTPS disabled+locked")
    test_private_browsing_disabled();        print("ok: DisablePrivateBrowsing=true")
    test_website_filter_patterns();          print("ok: WebsiteFilter patterns for domains+doh")
    test_cap_guard();                        print("ok: WebsiteFilter 1000-cap guard")
    test_reads_enforced_blocklist_file();    print("ok: reads blocklist_enforced.txt")
    test_reg_maps_gpo_layout();              print("ok: .reg maps Mozilla GPO layout")
    test_deterministic_output();             print("ok: deterministic JSON+.reg")
    test_json_well_formed();                 print("ok: JSON well-formed, under cap")
    print("Firefox policy gate: PASS")
