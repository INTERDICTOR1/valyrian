#!/usr/bin/env python3
"""
build_blocklist.py — deterministic merge builder for config/blocklist.txt.

Default (shipped): **local example only** — no category-specific upstream list.
Edit config/blocklist_curated_example.txt and config/additions.txt, then:

  python tools/build_blocklist.py build

Advanced: pin a remote plain-text domain list (one domain per line) with a fixed
SHA-256, then build with network verify:

  python tools/build_blocklist.py pin --raw-url https://example.com/list.txt --sha256 <hex>
  python tools/build_blocklist.py build

Merge (deterministic):
  blocklist.txt (full record):
    final = (upstream - allowlist) + additions + curated
  blocklist_enforced.txt (hosts + browser policy):
    enforced = (curated + additions) - allowlist
  both paths: normalize -> suffix-dedupe -> sort.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

USER_AGENT = "valyrian-blocklist-builder/1.0 (+stdlib urllib)"

# Repo-relative artifact paths.
REL_LOCKFILE = "config/blocklist.lock.json"
REL_OUT = "config/blocklist.txt"
REL_ENFORCED = "config/blocklist_enforced.txt"
REL_BUILDREC = "config/blocklist.build.json"
REL_ALLOWLIST = "config/allowlist.txt"
REL_ADDITIONS = "config/additions.txt"
REL_CURATED = "config/blocklist_curated_example.txt"

# Repo root (for bundled release/python certifi fallback).
_REPO_ROOT = Path(__file__).resolve().parent.parent
_BUNDLED_CACERT = (
    _REPO_ROOT / "release" / "python" / "Lib" / "site-packages" / "certifi" / "cacert.pem"
)

_https_opener: urllib.request.OpenerDirector | None = None

RELEASE_BLOCKLIST_NAMES = (
    "blocklist.txt",
    "blocklist_enforced.txt",
    "blocklist.lock.json",
    "doh_permitted.txt",
)

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "::ffff:0:0"}


def is_valid_hostname(s: str) -> bool:
    """A conservative DNS hostname check: 2+ labels, each 1-63 chars of
    [a-z0-9-] (no leading/trailing hyphen), total <= 253, and a TLD that
    contains a letter (so bare IPv4/IPv6 literals are rejected)."""
    if not s or len(s) > 253 or "." not in s:
        return False
    labels = s.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not _LABEL_RE.match(label):
            return False
    if not re.search(r"[a-z]", labels[-1]):
        return False
    return True


def normalize_domain(raw: str) -> str | None:
    """Return a normalized hostname, or None if the line is a comment/blank/
    invalid. Handles: comments (#), surrounding whitespace, case, optional
    scheme, hosts-format ("0.0.0.0 domain"), trailing path/port, leading www.,
    trailing dot."""
    if raw is None:
        return None
    s = raw.split("#", 1)[0].strip()
    if not s:
        return None
    s = s.lower()
    # hosts-format: "<ip> domain ..." -> take the domain token; else first token.
    parts = s.split()
    if len(parts) >= 2 and parts[0] in _HOSTS_IPS:
        s = parts[1]
    else:
        s = parts[0]
    # strip scheme, then any path, then any port.
    for pref in ("http://", "https://"):
        if s.startswith(pref):
            s = s[len(pref):]
    s = s.split("/", 1)[0]
    s = s.split(":", 1)[0]
    while s.startswith("www."):
        s = s[4:]
    s = s.rstrip(".")
    if not is_valid_hostname(s):
        return None
    return s


def parse_domains(text: str) -> set[str]:
    out: set[str] = set()
    for line in text.splitlines():
        d = normalize_domain(line)
        if d is not None:
            out.add(d)
    return out


def suffix_dedupe(domains: set[str]) -> set[str]:
    """Drop any domain that has an ancestor (a parent domain with >=2 labels)
    present in the set: blocking example.com already covers sub.example.com."""
    kept: set[str] = set()
    for d in domains:
        labels = d.split(".")
        covered = False
        # ancestors with >=2 labels: labels[1:], labels[2:], ... down to 2 labels.
        for i in range(1, len(labels) - 1):
            if ".".join(labels[i:]) in domains:
                covered = True
                break
        if not covered:
            kept.add(d)
    return kept


def merge(upstream: set[str], allowlist: set[str], additions: set[str],
          curated: set[str]) -> tuple[list[str], dict]:
    """final = (upstream - allowlist) + additions + curated, then suffix-dedupe
    and sort. Returns (sorted_list, stats). allowlist subtracts from upstream
    only; additions/curated are forced in so hand-curated entries survive."""
    after_allow = upstream - allowlist
    allowlist_subtracted = len(upstream & allowlist)
    additions_added = len(additions - after_allow)
    curated_folded_in = len(curated - (after_allow | additions))
    combined = after_allow | additions | curated
    deduped = suffix_dedupe(combined)
    stats = {
        "upstream_count": len(upstream),
        "allowlist_subtracted": allowlist_subtracted,
        "additions_added": additions_added,
        "curated_folded_in": curated_folded_in,
        "suffix_deduped": len(combined) - len(deduped),
        "final_count": len(deduped),
    }
    return sorted(deduped), stats


def merge_enforced(allowlist: set[str], additions: set[str],
                   curated: set[str]) -> tuple[list[str], dict]:
    """enforced = (curated | additions) - allowlist, suffix-deduped, sorted.

    Layer generators (hosts fan-out, Chrome/Edge URLBlocklist) consume this
    smaller list — not the full upstream record in blocklist.txt."""
    base = curated | additions
    after_allow = base - allowlist
    deduped = suffix_dedupe(after_allow)
    stats = {
        "curated_count": len(curated),
        "additions_count": len(additions),
        "allowlist_subtracted": len(base & allowlist),
        "suffix_deduped": len(after_allow) - len(deduped),
        "enforced_count": len(deduped),
    }
    return sorted(deduped), stats


def render(domains: list[str]) -> str:
    """Plain, one domain per line, trailing newline, LF. No comments (the layer
    generators parse this file as bare data)."""
    return "\n".join(domains) + ("\n" if domains else "")


# ---------------------------------------------------------------------------
# Local list IO
# ---------------------------------------------------------------------------

_LOCAL_HEADER = (
    "# one domain per line; blank lines and #-comments ignored.\n"
    "# managed by tools/build_blocklist.py\n"
)


def read_local_list(path: Path, *, create_if_missing: bool = False) -> set[str]:
    if not path.exists():
        if create_if_missing:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(_LOCAL_HEADER, encoding="utf-8", newline="\n")
        return set()
    return parse_domains(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8", newline="\n")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_enforced_from_local(repo_root: Path, *,
                              create_missing_lists: bool = False) -> tuple[list[str], dict]:
    """Write blocklist_enforced.txt from local curated/additions/allowlist only.
    No network, no lockfile — safe to run before `pin`."""
    allowlist = read_local_list(repo_root / REL_ALLOWLIST,
                                create_if_missing=create_missing_lists)
    additions = read_local_list(repo_root / REL_ADDITIONS,
                                create_if_missing=create_missing_lists)
    curated = read_local_list(repo_root / REL_CURATED)
    final, stats = merge_enforced(allowlist, additions, curated)
    text = render(final)
    out_path = repo_root / REL_ENFORCED
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8", newline="\n")
    stats["enforced_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return final, stats


# ---------------------------------------------------------------------------
# Network (isolated so tests can inject a fake fetcher)
# ---------------------------------------------------------------------------

def ca_bundle_path() -> str:
    """Resolve Mozilla CA bundle: certifi package or release/python vendored pem."""
    try:
        import certifi
        path = Path(certifi.where())
        if path.is_file():
            return str(path)
    except ImportError:
        pass
    if _BUNDLED_CACERT.is_file():
        return str(_BUNDLED_CACERT)
    raise SystemExit(
        "ERROR: no CA bundle for HTTPS (certifi missing).\n"
        "       Use release/python/python.exe or install certifi into the interpreter."
    )


def ssl_context() -> ssl.SSLContext:
    """CA bundle for embeddable Python (no Windows cert store integration)."""
    ctx = ssl.create_default_context(cafile=ca_bundle_path())
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def install_https_handler() -> None:
    """Register bundled-certifi HTTPS handler for all urllib requests in this process."""
    global _https_opener
    _https_opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_context())
    )
    urllib.request.install_opener(_https_opener)


def ensure_network_tls() -> None:
    """Idempotent: every pin/build network call uses bundled certifi (incl. meta.json)."""
    if _https_opener is None:
        install_https_handler()


def _https_opener_open(req: urllib.request.Request, timeout: int) -> bytes:
    ensure_network_tls()
    opener = _https_opener
    assert opener is not None
    with opener.open(req, timeout=timeout) as resp:
        return resp.read()


def http_get(url: str, *, accept: str | None = None, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if accept:
        req.add_header("Accept", accept)
    try:
        return _https_opener_open(req, timeout)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"ERROR: HTTP {e.code} fetching {url}: {e.reason}")
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, ssl.SSLError):
            raise SystemExit(
                f"ERROR: SSL verification failed fetching {url}: {reason}\n"
                f"       CA bundle: {ca_bundle_path()}\n"
                "       (embeddable Python needs certifi; see release/python/)"
            )
        raise SystemExit(
            f"ERROR: network failure fetching {url}: {reason}\n"
            "       (this builder needs direct internet access; no proxy support)")
    except Exception as e:  # noqa: BLE001 - surface anything else clearly
        raise SystemExit(f"ERROR: unexpected error fetching {url}: {e}")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def sync_release_config(repo_root: Path) -> None:
    """Copy built config blocklists into release/config/ for offline installs."""
    src_dir = repo_root / "config"
    dst_dir = repo_root / "release" / "config"
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in RELEASE_BLOCKLIST_NAMES:
        src = src_dir / name
        if not src.is_file():
            raise SystemExit(f"ERROR: missing {src} - run `build` first")
        shutil.copy2(src, dst_dir / name)
    print(f"[sync-release] copied {len(RELEASE_BLOCKLIST_NAMES)} files -> {dst_dir}")


def cmd_sync_release(repo_root: Path) -> int:
    sync_release_config(repo_root)
    print("[sync-release] run tools/build_embedded_python.py --write-sums to refresh SHA256SUMS")
    return 0


def cmd_pin(repo_root: Path, *, raw_url: str, expected_sha256: str,
            fetcher=http_get) -> int:
    ensure_network_tls()
    lock_path = repo_root / REL_LOCKFILE
    if not raw_url or not expected_sha256:
        raise SystemExit(
            "ERROR: pin requires --raw-url and --sha256 (hex digest of list bytes)")
    print(f"[pin] fetching blocklist: {raw_url}")
    content = fetcher(raw_url)
    actual = hashlib.sha256(content).hexdigest()
    if actual != expected_sha256.lower():
        raise SystemExit(
            f"ERROR: content sha256 mismatch (got {actual}, want {expected_sha256})")
    upstream_count = len(parse_domains(content.decode("utf-8", errors="replace")))
    lock = {
        "schema": 1,
        "source": "remote",
        "raw_url": raw_url,
        "sha256": expected_sha256.lower(),
        "upstream_count": upstream_count,
        "pinned_at_utc": utc_now_iso(),
    }
    write_json(lock_path, lock)
    print(f"[pin] wrote lockfile -> {lock_path}")
    print(f"[pin]   sha256={expected_sha256.lower()}")
    print(f"[pin]   upstream domains (normalized)={upstream_count}")
    print("[pin] done. Run `build` to regenerate config/blocklist.txt.")
    return 0


def load_lockfile(repo_root: Path) -> dict:
    lock_path = repo_root / REL_LOCKFILE
    if not lock_path.exists():
        raise SystemExit(
            f"ERROR: {REL_LOCKFILE} is missing. Shipped default uses "
            "source=local_example; run `build` or create a lockfile via `pin`.")
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except ValueError:
        raise SystemExit(f"ERROR: {REL_LOCKFILE} is not valid JSON")
    source = lock.get("source", "remote")
    if source == "local_example":
        return lock
    for key in ("raw_url", "sha256"):
        if not lock.get(key):
            raise SystemExit(f"ERROR: {REL_LOCKFILE} missing required key '{key}'")
    return lock


def cmd_build_local(repo_root: Path) -> int:
    allowlist = read_local_list(repo_root / REL_ALLOWLIST, create_if_missing=True)
    additions = read_local_list(repo_root / REL_ADDITIONS, create_if_missing=True)
    curated = read_local_list(repo_root / REL_CURATED, create_if_missing=True)
    final, stats = merge(set(), allowlist, additions, curated)
    text = render(final)
    out_path = repo_root / REL_OUT
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8", newline="\n")
    final_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    _, enforced_stats = build_enforced_from_local(
        repo_root, create_missing_lists=True)
    record = {
        "schema": 2,
        "source": "local_example",
        "final_sha256": final_sha,
        "built_at_utc": utc_now_iso(),
        **stats,
        "enforced_count": enforced_stats["enforced_count"],
        "enforced_sha256": enforced_stats["enforced_sha256"],
        "enforced_curated_count": enforced_stats["curated_count"],
        "enforced_additions_count": enforced_stats["additions_count"],
        "enforced_allowlist_subtracted": enforced_stats["allowlist_subtracted"],
        "enforced_suffix_deduped": enforced_stats["suffix_deduped"],
    }
    write_json(repo_root / REL_BUILDREC, record)
    print("[build] local example summary (full record -> blocklist.txt):")
    print(f"  curated folded in     : {stats['curated_folded_in']}")
    print(f"  additions added       : {stats['additions_added']}")
    print(f"  allowlist subtracted  : {stats['allowlist_subtracted']}")
    print(f"  FULL domains          : {stats['final_count']}")
    print(f"[build] wrote {REL_OUT} (sha256 {final_sha})")
    print("[build] enforced subset -> blocklist_enforced.txt:")
    print(f"  ENFORCED domains      : {enforced_stats['enforced_count']}")
    print(f"[build] wrote {REL_ENFORCED} "
          f"(sha256 {enforced_stats['enforced_sha256']})")
    sync_release_config(repo_root)
    return 0


def cmd_build(repo_root: Path, fetcher=http_get) -> int:
    lock = load_lockfile(repo_root)
    if lock.get("source") == "local_example":
        return cmd_build_local(repo_root)
    ensure_network_tls()
    raw_url = lock["raw_url"]
    expected = lock["sha256"]

    print(f"[build] refetching pinned blocklist: {raw_url}")
    content = fetcher(raw_url)
    actual = hashlib.sha256(content).hexdigest()
    if actual != expected:
        raise SystemExit(
            "ERROR: pinned content hash MISMATCH — refusing to build.\n"
            f"       expected sha256 {expected}\n"
            f"       actual   sha256 {actual}\n"
            "       Re-run `pin` deliberately if you intend to move to a new version.")
    print(f"[build] hash OK ({actual})")

    upstream = parse_domains(content.decode("utf-8", errors="replace"))
    allowlist = read_local_list(repo_root / REL_ALLOWLIST, create_if_missing=True)
    additions = read_local_list(repo_root / REL_ADDITIONS, create_if_missing=True)
    curated = read_local_list(repo_root / REL_CURATED)

    final, stats = merge(upstream, allowlist, additions, curated)
    text = render(final)
    out_path = repo_root / REL_OUT
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8", newline="\n")
    final_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()

    _, enforced_stats = build_enforced_from_local(
        repo_root, create_missing_lists=True)

    record = {
        "schema": 1,
        "source": "remote",
        "raw_url": raw_url,
        "upstream_sha256": expected,
        "final_sha256": final_sha,
        "built_at_utc": utc_now_iso(),
        **stats,
        "enforced_count": enforced_stats["enforced_count"],
        "enforced_sha256": enforced_stats["enforced_sha256"],
        "enforced_curated_count": enforced_stats["curated_count"],
        "enforced_additions_count": enforced_stats["additions_count"],
        "enforced_allowlist_subtracted": enforced_stats["allowlist_subtracted"],
        "enforced_suffix_deduped": enforced_stats["suffix_deduped"],
    }
    write_json(repo_root / REL_BUILDREC, record)

    print("[build] summary (full record -> blocklist.txt):")
    print(f"  upstream domains      : {stats['upstream_count']}")
    print(f"  allowlist subtracted  : {stats['allowlist_subtracted']}")
    print(f"  additions added       : {stats['additions_added']}")
    print(f"  curated folded in     : {stats['curated_folded_in']}")
    print(f"  suffix-deduped (drop) : {stats['suffix_deduped']}")
    print(f"  FULL domains          : {stats['final_count']}")
    print(f"[build] wrote {REL_OUT} (sha256 {final_sha})")
    print("[build] summary (enforced subset -> blocklist_enforced.txt):")
    print(f"  curated domains       : {enforced_stats['curated_count']}")
    print(f"  additions domains     : {enforced_stats['additions_count']}")
    print(f"  allowlist subtracted  : {enforced_stats['allowlist_subtracted']}")
    print(f"  suffix-deduped (drop) : {enforced_stats['suffix_deduped']}")
    print(f"  ENFORCED domains      : {enforced_stats['enforced_count']}")
    print(f"[build] wrote {REL_ENFORCED} "
          f"(sha256 {enforced_stats['enforced_sha256']})")
    print(f"[build] wrote {REL_BUILDREC}")
    sync_release_config(repo_root)
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="build_blocklist.py",
        description="Fetch-pin-merge builder for config/blocklist.txt")
    parser.add_argument(
        "--repo-root", default=str(Path(__file__).resolve().parent.parent),
        help="repository root (defaults to the parent of tools/)")
    sub = parser.add_subparsers(dest="command", required=True)
    pin_p = sub.add_parser(
        "pin",
        help="record a remote plain-text domain list URL + sha256 (network)",
    )
    pin_p.add_argument("--raw-url", required=True, help="HTTPS URL to domain list")
    pin_p.add_argument("--sha256", required=True, help="expected sha256 of list bytes")
    sub.add_parser("build", help="merge local lists (+ optional remote upstream)")
    sub.add_parser(
        "sync-release",
        help="copy config blocklists -> release/config/ (offline, no network)",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    if args.command == "pin":
        ensure_network_tls()
        return cmd_pin(repo_root, raw_url=args.raw_url, sha256=args.sha256)
    if args.command == "build":
        return cmd_build(repo_root)
    if args.command == "sync-release":
        return cmd_sync_release(repo_root)
    parser.error(f"unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
