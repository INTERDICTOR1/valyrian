"""
test_hosts.py — verification gate for unit W05.

Pure-stdlib (no pytest needed). Proves:
  1. every blocked domain + the standard subdomain set is sinkholed to 0.0.0.0/::
  2. known DoH hostnames are sinkholed too (closes the encrypted-DNS lazy bypass)
  3. merge is IDEMPOTENT: applying twice yields a byte-identical hosts file
  4. merge PRESERVES unmanaged lines the OS/user put outside the markers
  5. no duplicate host entries inside the managed block

Run:  python windows/gen/test_hosts.py
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import hosts_gen as hg
import binderconfig as cfg
import build_blocklist as bb


def _ensure_enforced_from_local():
    enforced = cfg.DEFAULT_CONFIG_DIR / "blocklist_enforced.txt"
    if not enforced.exists():
        bb.build_enforced_from_local(cfg.REPO_ROOT)


def _sample_config(tmp: Path) -> Path:
    (tmp / "blocklist_enforced.txt").write_text(
        "facebook.com\nwww.youtube.com\nhttps://reddit.com/r/all\n# comment\n",
        encoding="utf-8")
    (tmp / "doh_endpoints.txt").write_text(
        "ip 1.1.1.1\nhost cloudflare-dns.com\nhost dns.google\n", encoding="utf-8")
    (tmp / "approved_resolvers.txt").write_text("192.168.1.1\n", encoding="utf-8")
    return tmp


def test_every_domain_sinkholed():
    _ensure_enforced_from_local()
    block = hg.build()  # uses real repo config
    blocklist = cfg.load_enforced_blocklist()
    for domain in blocklist:
        assert f"{hg.SINK_V4}\t{domain}" in block, f"missing v4 for {domain}"
        assert f"{hg.SINK_V4}\twww.{domain}" in block, f"missing www for {domain}"
        assert f"{hg.SINK_V6}\t{domain}" in block, f"missing v6 for {domain}"


def test_doh_hostnames_sinkholed():
    with tempfile.TemporaryDirectory() as d:
        cfgdir = _sample_config(Path(d))
        block = hg.build(cfgdir)
        for host in ("cloudflare-dns.com", "dns.google"):
            assert f"{hg.SINK_V4}\t{host}" in block, host


def test_idempotent_merge():
    block = hg.build()
    base = "127.0.0.1\tlocalhost\n::1\tlocalhost\n10.0.0.5\tprinter.lan\n"
    once = hg.merge_into_hosts(base, block)
    twice = hg.merge_into_hosts(once, block)
    assert once == twice, "merge is not idempotent"
    # a third pass with a fresh build must also be stable
    assert hg.merge_into_hosts(twice, hg.build()) == once


def test_preserves_unmanaged_lines():
    block = hg.build()
    base = "127.0.0.1\tlocalhost\n10.0.0.5\tprinter.lan\n"
    merged = hg.merge_into_hosts(base, block)
    assert "127.0.0.1\tlocalhost" in merged
    assert "10.0.0.5\tprinter.lan" in merged


def test_no_duplicate_entries():
    # overlapping inputs (youtube.com appears as bare + www in config)
    block = hg.generate_block(["youtube.com"], ["dns.google"])
    body = [l for l in block.splitlines()
            if l and not l.startswith("#") and l not in (hg.BEGIN, hg.END)]
    assert len(body) == len(set(body)), "duplicate hosts entries present"


if __name__ == "__main__":
    test_every_domain_sinkholed()
    print("ok: every blocked domain + subdomains sinkholed to 0.0.0.0/::")
    test_doh_hostnames_sinkholed()
    print("ok: known DoH hostnames sinkholed")
    test_idempotent_merge()
    print("ok: merge is idempotent (apply-twice == apply-once)")
    test_preserves_unmanaged_lines()
    print("ok: unmanaged hosts lines preserved")
    test_no_duplicate_entries()
    print("ok: no duplicate entries in managed block")
    print("W05 gate: PASS")
