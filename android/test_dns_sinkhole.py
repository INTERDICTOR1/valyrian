"""
test_dns_sinkhole.py — verification gate for unit AD02 (logic half).

Pure-stdlib. Crafts real DNS query packets and proves:
  1. QNAME parsing reconstructs the queried name (incl. multi-label)
  2. a blocked domain AND its subdomains -> "block" + a valid NXDOMAIN response
  3. an unrelated domain -> "pass" (forward upstream unchanged)
  4. the NXDOMAIN response is well-formed: QR=1, RCODE=3, ANCOUNT=0, txid echoed
  5. matching uses the SHARED config/blocklist.txt (same truth as every layer)

Run:  python android/test_dns_sinkhole.py
"""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dns_sinkhole as ds


def make_query(name: str, txid: int = 0x1234, rd: bool = True) -> bytes:
    flags = (rd & 1) << 8                 # RD bit in the high flags byte
    header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
    q = b""
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    q += b"\x00"                          # root terminator
    q += struct.pack(">HH", 1, 1)         # QTYPE=A, QCLASS=IN
    return header + q


def test_parse_qname():
    pkt = make_query("m.youtube.com")
    assert ds.parse_qname(pkt) == "m.youtube.com"


def test_blocked_domain_and_subdomain():
    blockset = {"youtube.com", "facebook.com"}
    for name in ("youtube.com", "www.youtube.com", "m.youtube.com",
                 "i.ytimg.youtube.com"):
        action, resp = ds.decide(make_query(name), blockset)
        assert action == "block", name
        assert resp is not None


def test_allowed_domain_passes():
    blockset = {"youtube.com"}
    action, resp = ds.decide(make_query("example.com"), blockset)
    assert action == "pass"
    assert resp is None
    # near-miss must NOT over-block (notyoutube.com is a different registrable name)
    action2, _ = ds.decide(make_query("notyoutube.com"), blockset)
    assert action2 == "pass"


def test_nxdomain_well_formed():
    pkt = make_query("youtube.com", txid=0xBEEF)
    resp = ds.build_nxdomain(pkt)
    txid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", resp[:12])
    assert txid == 0xBEEF                 # transaction id echoed
    assert (flags & 0x8000) != 0          # QR = response
    assert (flags & 0x000F) == 3          # RCODE = NXDOMAIN
    assert an == 0                        # no answers
    assert qd == 1                        # question echoed back


def test_uses_shared_blocklist():
    blockset = ds.load_blockset()         # real config/blocklist.txt
    assert "youtube.com" in blockset      # ships in the default list
    action, _ = ds.decide(make_query("www.youtube.com"), blockset)
    assert action == "block"


if __name__ == "__main__":
    test_parse_qname();                  print("ok: QNAME parsed correctly")
    test_blocked_domain_and_subdomain(); print("ok: blocked domain + subdomains -> NXDOMAIN")
    test_allowed_domain_passes();        print("ok: allowed domains pass, no over-block")
    test_nxdomain_well_formed();         print("ok: NXDOMAIN response well-formed")
    test_uses_shared_blocklist();        print("ok: uses shared config/blocklist.txt")
    print("AD02 logic gate: PASS")
