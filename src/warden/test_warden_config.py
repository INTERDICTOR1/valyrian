"""
test_warden_config.py — verification gate for unit W01 (logic half).

Pure-stdlib. Proves the seal-gating contract the C++ service implements:
  1. the shipped config/warden.json is valid and defaults to mode=observe
  2. PRE-SEAL (no marker) the warden is ALWAYS dry-run, even if mode=enforce
     -> the "dry-run until seal" hard rule cannot be violated by config alone
  3. POST-SEAL it enforces only when mode=enforce (sealed + observe stays observe)
  4. invalid configs are rejected (bad mode, missing keys, bad interval)

Run:  python windows/warden/test_warden_config.py
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import warden_config as wc

REPO = Path(__file__).resolve().parents[2]


def test_shipped_config_valid_and_observe():
    cfg = wc.load(REPO / "config" / "warden.json")
    assert cfg["mode"] == "observe"
    # with no seal marker present, effective mode must be observe (dry-run)
    assert wc.effective_mode(cfg, seal=False) == "observe"
    assert wc.is_dry_run(cfg, seal=False)


def test_preseal_is_always_dry_run():
    cfg = dict(wc.load(REPO / "config" / "warden.json"))
    cfg["mode"] = "enforce"          # even if someone flips the flag early...
    assert wc.effective_mode(cfg, seal=False) == "observe"  # ...no enforcement
    assert wc.is_dry_run(cfg, seal=False)


def test_postseal_enforces_only_when_optedin():
    cfg = dict(wc.load(REPO / "config" / "warden.json"))
    cfg["mode"] = "enforce"
    assert wc.effective_mode(cfg, seal=True) == "enforce"
    cfg["mode"] = "observe"
    assert wc.effective_mode(cfg, seal=True) == "observe"  # sealed but not opted-in


def test_seal_marker_existence():
    cfg = dict(wc.load(REPO / "config" / "warden.json"))
    with tempfile.TemporaryDirectory() as d:
        marker = Path(d) / "SEALED"
        cfg["seal_marker"] = str(marker)
        assert wc.seal_present(cfg) is False
        marker.write_text("sealed")
        assert wc.seal_present(cfg) is True


def test_invalid_configs_rejected():
    base = wc.load(REPO / "config" / "warden.json")
    for mutate in (
        lambda c: c.update(mode="paranoid"),
        lambda c: c.pop("spec_path"),
        lambda c: c.update(heal_interval_seconds=0),
        lambda c: c.update(heal_interval_seconds="soon"),
    ):
        c = dict(base)
        mutate(c)
        try:
            wc.validate(c)
        except wc.ConfigError:
            continue
        raise AssertionError(f"invalid config accepted: {c}")


if __name__ == "__main__":
    test_shipped_config_valid_and_observe(); print("ok: shipped config valid, defaults observe")
    test_preseal_is_always_dry_run();        print("ok: pre-seal is ALWAYS dry-run")
    test_postseal_enforces_only_when_optedin(); print("ok: post-seal enforces only when opted-in")
    test_seal_marker_existence();            print("ok: seal marker existence detected")
    test_invalid_configs_rejected();         print("ok: invalid configs rejected")
    print("W01 logic gate: PASS")
