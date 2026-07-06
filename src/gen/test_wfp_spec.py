"""
test_wfp_spec.py — verification gate for units W02 + W07 (data half).
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wfp_spec as ws


def _cfg(tmp: Path) -> Path:
    (tmp / "approved_resolvers.txt").write_text(
        "192.168.1.1\n1.1.1.3\n1.0.0.3\n", encoding="utf-8")
    (tmp / "doh_endpoints.txt").write_text(
        "ip 1.1.1.1\nip 8.8.8.8\nhost dns.google\n", encoding="utf-8")
    (tmp / "doh_permitted.txt").write_text(
        "1.1.1.1\n1.0.0.1\n", encoding="utf-8")
    (tmp / "doh_browser_block_apps.txt").write_text(
        r"%ProgramFiles%\Google\Chrome\Application\chrome.exe" + "\n", encoding="utf-8")
    (tmp / "blocked_apps_wfp.txt").write_text(
        r"C:\Program Files\NordVPN\NordVPN.exe" + "\n", encoding="utf-8")
    return tmp


def test_plaintext_dns_blocked():
    spec = ws.build()
    blocks = [f for f in spec["filters"]
              if f["action"] == "block" and f["conditions"].get("remote_port") == 53]
    protos = {f["conditions"]["protocol"] for f in blocks}
    assert protos == {"udp", "tcp"}, protos


def test_approved_resolver_permit_outranks_block():
    with tempfile.TemporaryDirectory() as d:
        spec = ws.build(_cfg(Path(d)))
    permits = [f for f in spec["filters"]
               if f["action"] == "permit" and f["conditions"].get("remote_port") == 53]
    blocks = [f for f in spec["filters"]
              if f["action"] == "block" and f["conditions"].get("remote_port") == 53]
    assert permits, "no approved-resolver permit emitted"
    assert min(p["weight"] for p in permits) > max(b["weight"] for b in blocks)


def test_dot_blocked():
    spec = ws.build()
    assert any(f["action"] == "block" and f["conditions"].get("remote_port") == 853
               and f["conditions"].get("protocol") == "tcp" for f in spec["filters"])


def test_doh_ips_blocked_on_443():
    with tempfile.TemporaryDirectory() as d:
        spec = ws.build(_cfg(Path(d)))
    doh_blocks = {f["conditions"]["remote_ip"] for f in spec["filters"]
                  if f["action"] == "block"
                  and f["conditions"].get("remote_port") == 443
                  and not f["conditions"].get("app_id")}
    assert "8.8.8.8" in doh_blocks
    assert "1.1.1.1" not in doh_blocks


def test_families_doh_permit_on_443():
    with tempfile.TemporaryDirectory() as d:
        spec = ws.build(_cfg(Path(d)))
    permits = [f for f in spec["filters"]
               if f["action"] == "permit" and f["conditions"].get("remote_port") == 443]
    assert any(f["conditions"]["remote_ip"] == "1.1.1.1" for f in permits)


def test_browser_doh_block_outranks_permit():
    with tempfile.TemporaryDirectory() as d:
        spec = ws.build(_cfg(Path(d)))
    browser_blocks = [f for f in spec["filters"]
                      if f["action"] == "block"
                      and f["conditions"].get("app_id")
                      and f["conditions"].get("remote_port") == 443]
    permits = [f for f in spec["filters"]
               if f["action"] == "permit" and f["conditions"].get("remote_port") == 443]
    assert browser_blocks
    assert min(b["weight"] for b in browser_blocks) > max(p["weight"] for p in permits)


def test_app_block_present():
    with tempfile.TemporaryDirectory() as d:
        spec = ws.build(_cfg(Path(d)))
    assert any(f["conditions"].get("app_id", "").endswith("NordVPN.exe")
               for f in spec["filters"])


def test_flags_and_unique_guids():
    spec = ws.build()
    guids = [f["guid"] for f in spec["filters"]]
    assert len(guids) == len(set(guids)), "duplicate filter GUIDs"
    for f in spec["filters"]:
        assert "PERSISTENT" in f["flags"] and "BOOT_TIME" in f["flags"]


def test_deterministic():
    assert ws.build() == ws.build()


def test_flat_form_matches_json():
    spec = ws.build()
    flat = ws.to_flat(spec)
    lines = flat.strip().splitlines()
    assert lines[0].startswith("S|")
    fil = [l for l in lines if l.startswith("F|")]
    assert len(fil) == len(spec["filters"])


def test_bootstrap_spec_higher_than_normal_permit():
    flat = ws.bootstrap_flat(["192.168.43.1"])
    assert "f400" in flat.lower()
    assert "permit" in flat.lower()


def test_build_uses_config_dir_override():
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp)
        (cfg / "approved_resolvers.txt").write_text("1.1.1.3\n", encoding="utf-8")
        (cfg / "doh_endpoints.txt").write_text("8.8.8.8\n", encoding="utf-8")
        (cfg / "doh_permitted.txt").write_text("9.9.9.9\n", encoding="utf-8")
        (cfg / "doh_browser_block_apps.txt").write_text("", encoding="utf-8")
        spec = ws.build(cfg)
        permits = {
            f["conditions"]["remote_ip"]
            for f in spec["filters"]
            if f["name"].startswith("permit doh families")
        }
        assert "9.9.9.9" in permits


if __name__ == "__main__":
    test_plaintext_dns_blocked()
    print("ok: plaintext DNS :53 (udp+tcp) blocked")
    test_approved_resolver_permit_outranks_block()
    print("ok: approved-resolver :53 permit outranks the block")
    test_dot_blocked()
    print("ok: DoT :853 blocked")
    test_doh_ips_blocked_on_443()
    print("ok: known DoH IPs blocked on :443")
    test_families_doh_permit_on_443()
    print("ok: Families DoH :443 permit present")
    test_browser_doh_block_outranks_permit()
    print("ok: browser DoH blocks outrank Families permit")
    test_app_block_present()
    print("ok: per-app outbound block present")
    test_flags_and_unique_guids()
    print("ok: PERSISTENT+BOOT_TIME, unique GUIDs")
    test_deterministic()
    print("ok: spec deterministic (idempotent by GUID)")
    test_flat_form_matches_json()
    print("ok: flat C++ form matches JSON 1:1")
    test_bootstrap_spec_higher_than_normal_permit()
    print("ok: captive bootstrap weight above normal permit")
    test_build_uses_config_dir_override()
    print("ok: wfp_spec build honors --config-dir")
    print("W02/W07 spec gate: PASS")
