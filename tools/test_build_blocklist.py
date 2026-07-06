#!/usr/bin/env python3
"""
test_build_blocklist.py — OFFLINE tests for tools/build_blocklist.py.

No network: the upstream fetch is replaced by a fake fetcher returning a small
in-memory fixture. Covers normalization, allowlist subtraction, additions,
suffix-dedupe, deterministic byte-identical output, and that `build` aborts when
the lockfile is missing or the pinned hash mismatches.

Run:  python tools/test_build_blocklist.py
"""

from __future__ import annotations

import hashlib
import json
import ssl
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_blocklist as b


# A small fake upstream "plain domain list" exercising the messy cases the
# normalizer must clean up.
FIXTURE = "\n".join([
    "# upstream fixture header",
    "",
    "Example.com",
    "www.sub.Example.com",   # www-strip + subdomain (dedupe vs example.com)
    "FOO.org",
    "bar.org",               # will be allowlisted away
    "baz.net",
    "0.0.0.0 hosts.example",  # hosts-format -> hosts.example
    "https://Scheme.test/path",  # scheme + path stripped -> scheme.test
    "1.2.3.4",               # bare IP -> rejected
    "notld",                 # single label -> rejected
    "a_b.com",               # underscore -> rejected
]) + "\n"
FIXTURE_BYTES = FIXTURE.encode("utf-8")
FIXTURE_SHA = hashlib.sha256(FIXTURE_BYTES).hexdigest()


def fake_fetcher(url, *, accept=None, timeout=120):
    return FIXTURE_BYTES


class TestNetworkTls(unittest.TestCase):
    def test_ca_bundle_path_exists(self):
        path = Path(b.ca_bundle_path())
        self.assertTrue(path.is_file(), path)

    def test_ssl_context_verifies(self):
        ctx = b.ssl_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_ensure_network_tls_installs_opener(self):
        b._https_opener = None
        b.ensure_network_tls()
        self.assertIsNotNone(b._https_opener)


class TestNormalization(unittest.TestCase):
    def test_cases(self):
        self.assertEqual(b.normalize_domain("WWW.Example.COM"), "example.com")
        self.assertEqual(b.normalize_domain("  foo.com  "), "foo.com")
        self.assertEqual(b.normalize_domain("0.0.0.0 bar.com"), "bar.com")
        self.assertEqual(b.normalize_domain("https://Sub.Example.com/x"),
                         "sub.example.com")
        self.assertEqual(b.normalize_domain("host.com:8443"), "host.com")
        self.assertEqual(b.normalize_domain("trailing.dot.com."), "trailing.dot.com")
        for bad in ("", "   ", "# comment", "domain # c", "1.2.3.4", "notld",
                    "a_b.com", "-bad.com", "bad-.com"):
            self.assertIsNone(b.normalize_domain(bad), bad)

    def test_parse_dedupes_set(self):
        text = "A.com\na.com\nB.com\n"
        self.assertEqual(b.parse_domains(text), {"a.com", "b.com"})


class TestMerge(unittest.TestCase):
    def test_allowlist_subtraction(self):
        up = {"a.com", "b.com", "c.com"}
        final, stats = b.merge(up, {"b.com"}, set(), set())
        self.assertEqual(final, ["a.com", "c.com"])
        self.assertEqual(stats["allowlist_subtracted"], 1)

    def test_additions(self):
        up = {"a.com"}
        final, stats = b.merge(up, set(), {"d.com"}, set())
        self.assertEqual(final, ["a.com", "d.com"])
        self.assertEqual(stats["additions_added"], 1)

    def test_curated_folds_in(self):
        up = {"a.com"}
        final, stats = b.merge(up, set(), set(), {"keep.io"})
        self.assertIn("keep.io", final)
        self.assertEqual(stats["curated_folded_in"], 1)

    def test_suffix_dedupe(self):
        up = {"example.com", "sub.example.com", "deep.sub.example.com", "foo.org"}
        final, _ = b.merge(up, set(), set(), set())
        self.assertEqual(final, ["example.com", "foo.org"])

    def test_addition_child_dropped_by_upstream_parent(self):
        up = {"example.com"}
        final, _ = b.merge(up, set(), {"child.example.com"}, set())
        self.assertEqual(final, ["example.com"])

    def test_render_is_lf_with_trailing_newline(self):
        self.assertEqual(b.render(["a.com", "b.com"]), "a.com\nb.com\n")
        self.assertEqual(b.render([]), "")


class TestMergeEnforced(unittest.TestCase):
    def test_enforced_is_curated_plus_additions_minus_allowlist(self):
        curated = {"keep.io", "example.com"}
        additions = {"added.com", "foo.org", "sub2.foo.org"}
        allowlist = {"keep.io"}  # subtract from enforced base only
        final, stats = b.merge_enforced(allowlist, additions, curated)
        self.assertEqual(final, ["added.com", "example.com", "foo.org"])
        self.assertEqual(stats["curated_count"], 2)
        self.assertEqual(stats["additions_count"], 3)
        self.assertEqual(stats["allowlist_subtracted"], 1)
        self.assertEqual(stats["enforced_count"], 3)

    def test_build_enforced_from_local_writes_file(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "config").mkdir()
        (tmp / b.REL_CURATED).write_text("curated.io\nexample.com\n",
                                         encoding="utf-8")
        (tmp / b.REL_ADDITIONS).write_text("added.com\n", encoding="utf-8")
        (tmp / b.REL_ALLOWLIST).write_text("example.com\n", encoding="utf-8")
        final, stats = b.build_enforced_from_local(tmp)
        self.assertEqual(final, ["added.com", "curated.io"])
        self.assertEqual(stats["enforced_count"], 2)
        self.assertTrue((tmp / b.REL_ENFORCED).exists())


class TestBuildFlow(unittest.TestCase):
    def _setup_repo(self, *, with_lock=True, lock_sha=FIXTURE_SHA,
                    allowlist="", additions="", curated=""):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "config").mkdir()
        (tmp / "config" / "doh_permitted.txt").write_text(
            "# test fixture\n1.1.1.1\n", encoding="utf-8",
        )
        if with_lock:
            b.write_json(tmp / b.REL_LOCKFILE, {
                "schema": 1,
                "source": "remote",
                "raw_url": "https://example.invalid/pinned",
                "sha256": lock_sha,
                "upstream_count": 0,
                "pinned_at_utc": "2026-01-01T00:00:00Z",
            })
        if allowlist:
            (tmp / b.REL_ALLOWLIST).write_text(allowlist, encoding="utf-8")
        if additions:
            (tmp / b.REL_ADDITIONS).write_text(additions, encoding="utf-8")
        if curated:
            (tmp / b.REL_CURATED).write_text(curated, encoding="utf-8")
        return tmp

    def test_build_aborts_when_lockfile_missing(self):
        tmp = self._setup_repo(with_lock=False)
        with self.assertRaises(SystemExit):
            b.cmd_build(tmp, fetcher=fake_fetcher)

    def test_build_aborts_on_hash_mismatch(self):
        tmp = self._setup_repo(lock_sha="00" * 32)
        with self.assertRaises(SystemExit) as ctx:
            b.cmd_build(tmp, fetcher=fake_fetcher)
        self.assertIn("MISMATCH", str(ctx.exception))

    def test_build_happy_path_and_determinism(self):
        tmp = self._setup_repo(
            allowlist="# never block\nbar.org\n",
            additions="added.com\nFOO.org\nsub2.foo.org\n",
            curated="curated.io\nexample.com\n")
        rc = b.cmd_build(tmp, fetcher=fake_fetcher)
        self.assertEqual(rc, 0)

        out = tmp / b.REL_OUT
        first = out.read_bytes()
        expected = (
            "added.com\nbaz.net\ncurated.io\nexample.com\n"
            "foo.org\nhosts.example\nscheme.test\n"
        ).encode("utf-8")
        self.assertEqual(first, expected)

        enforced = (tmp / b.REL_ENFORCED).read_bytes()
        enforced_expected = (
            "added.com\ncurated.io\nexample.com\nfoo.org\n"
        ).encode("utf-8")
        self.assertEqual(enforced, enforced_expected)

        # idempotent: a second build yields byte-identical blocklist.txt.
        b.cmd_build(tmp, fetcher=fake_fetcher)
        self.assertEqual(out.read_bytes(), first)
        self.assertEqual((tmp / b.REL_ENFORCED).read_bytes(), enforced)

        rec = json.loads((tmp / b.REL_BUILDREC).read_text(encoding="utf-8"))
        self.assertEqual(rec["allowlist_subtracted"], 1)   # bar.org
        self.assertEqual(rec["additions_added"], 2)        # added.com, sub2.foo.org
        self.assertEqual(rec["curated_folded_in"], 1)      # curated.io
        self.assertEqual(rec["final_count"], 7)
        self.assertEqual(rec["enforced_count"], 4)
        self.assertEqual(rec["final_sha256"],
                         hashlib.sha256(first).hexdigest())
        self.assertEqual(rec["enforced_sha256"],
                         hashlib.sha256(enforced).hexdigest())

    def test_build_creates_missing_local_lists(self):
        tmp = self._setup_repo()
        b.cmd_build(tmp, fetcher=fake_fetcher)
        self.assertTrue((tmp / b.REL_ALLOWLIST).exists())
        self.assertTrue((tmp / b.REL_ADDITIONS).exists())


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    ok = result.wasSuccessful()
    print("\nbuild_blocklist gate:", "PASS" if ok else "FAIL")
    raise SystemExit(0 if ok else 1)
