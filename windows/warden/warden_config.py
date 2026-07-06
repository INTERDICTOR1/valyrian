"""
warden_config.py — unit W01 (logic half): the canonical warden config contract.

This module is the SINGLE SOURCE OF TRUTH for the rule that the C++ service
(warden.cpp) implements: the warden runs in DRY-RUN ("observe") until the H90
seal, and only enforces once a seal marker exists AND the config opts into
enforcement. Pre-seal it logs intended heals and changes nothing.

  effective_mode(config, seal_present):
     "enforce"  iff  config.mode == "enforce"  AND  seal_present
     "observe"  otherwise   (the safe default; can never enforce by accident)

Keeping this as testable Python lets us PROVE the seal-gating without compiling
or installing the service (those are the handed-off live-Windows gates). The C++
reads the same warden.json and checks os-existence of the same seal_marker.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

REQUIRED_KEYS = {
    "mode", "heal_interval_seconds", "data_dir", "spec_path",
    "browser_policy_reg", "firefox_policy_reg", "applocker_xml", "hosts_block",
    "log_path", "seal_marker",
}
VALID_MODES = {"observe", "enforce"}


class ConfigError(ValueError):
    pass


def load(path: str | Path) -> dict:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    validate(cfg)
    return cfg


def validate(cfg: dict) -> None:
    missing = REQUIRED_KEYS - cfg.keys()
    if missing:
        raise ConfigError(f"warden config missing keys: {sorted(missing)}")
    if cfg["mode"] not in VALID_MODES:
        raise ConfigError(f"mode must be one of {VALID_MODES}, got {cfg['mode']!r}")
    if not isinstance(cfg["heal_interval_seconds"], int) or \
            cfg["heal_interval_seconds"] <= 0:
        raise ConfigError("heal_interval_seconds must be a positive int")


def seal_present(cfg: dict) -> bool:
    return os.path.exists(cfg["seal_marker"])


def effective_mode(cfg: dict, seal: bool | None = None) -> str:
    """Resolve the mode the warden should actually run in. Defaults to the SAFE
    'observe' unless explicitly opted-in AND sealed."""
    if seal is None:
        seal = seal_present(cfg)
    return "enforce" if (cfg.get("mode") == "enforce" and seal) else "observe"


def is_dry_run(cfg: dict, seal: bool | None = None) -> bool:
    return effective_mode(cfg, seal) == "observe"
