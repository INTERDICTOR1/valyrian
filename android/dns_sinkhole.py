"""
dns_sinkhole.py — unit AD02 (logic half): the canonical DNS-sinkhole contract.

The Android SinkholeVpnService (SinkholeVpnService.kt) implements EXACTLY this
behavior; keeping a Python reference lets us PROVE the packet parsing + block
decision with crafted DNS packets on a bare Python (no Android device, no
emulator, no JVM). Building/running the VPN is the handed-off device gate.

Behavior:
  * parse the queried name (QNAME) out of a DNS query packet
  * a name is BLOCKED if it equals a blocklist domain or is a subdomain of one
    (so blocking youtube.com also covers www.youtube.com, m.youtube.com, ...)
  * blocked  -> synthesize an NXDOMAIN response (RCODE=3), so no app reaches the
                host, for ALL apps on the device (VPN sees every packet)
  * allowed  -> caller forwards the query upstream unchanged (pass-through)

Both the Kotlin and this module read the SAME config/blocklist.txt.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "windows" / "gen"))
import binderconfig as cfg  # reuse the shared loader + normalizer


def load_blockset(config_dir=cfg.DEFAULT_CONFIG_DIR) -> set[str]:
    return set(cfg.load_blocklist(config_dir))


def is_blocked(qname: str, blockset: set[str]) -> bool:
    name = qname.strip(".").lower()
    if name.startswith("www."):
        name = name[4:]
    parts = name.split(".")
    # check the name and every parent suffix against the blockset
    for i in range(len(parts) - 1):
        suffix = ".".join(parts[i:])
        if suffix in blockset:
            return True
    return name in blockset


def parse_qname(packet: bytes) -> str:
    """Extract the QNAME from a DNS query (header is 12 bytes; QNAME is a series
    of length-prefixed labels terminated by a zero byte). No compression in
    queries, so this stays simple."""
    if len(packet) < 13:
        raise ValueError("packet too short for a DNS query")
    i = 12
    labels: list[str] = []
    while True:
        if i >= len(packet):
            raise ValueError("malformed QNAME (no terminator)")
        length = packet[i]
        i += 1
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("unexpected compression pointer in query")
        labels.append(packet[i:i + length].decode("ascii", "strict"))
        i += length
    return ".".join(labels)


def build_nxdomain(query: bytes) -> bytes:
    """Turn a query packet into an NXDOMAIN response: copy the header+question,
    set QR=1, RCODE=3 (Name Error), ANCOUNT=0."""
    if len(query) < 12:
        raise ValueError("not a DNS message")
    txid = query[0:2]
    # flags: QR=1, Opcode=0, AA=0, TC=0, RD(copy from query), RA=1, RCODE=3
    rd = query[2] & 0x01
    flags = 0x8000 | (rd << 8) | 0x0080 | 0x0003
    qdcount = query[4:6]
    header = txid + struct.pack(">H", flags) + qdcount + b"\x00\x00" * 3
    question = query[12:]  # the original question section
    return header + question


def decide(packet: bytes, blockset: set[str]) -> tuple[str, bytes | None]:
    """Return ("block", nxdomain_bytes) or ("pass", None)."""
    qname = parse_qname(packet)
    if is_blocked(qname, blockset):
        return "block", build_nxdomain(packet)
    return "pass", None
