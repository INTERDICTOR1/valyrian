"""
applocker_gen.py — unit W04: AppLocker policy generator.

Emits an AppLocker XML policy for the Exe rule collection that:
  * ALLOWS the default trusted locations (%WINDIR%\\*, %PROGRAMFILES%\\*) so the OS
    and installed apps keep working,
  * ALLOWS the explicitly approved browser(s) from config/approved_apps.txt,
  * DENIES execution from the classic "drop a fresh binary and run it" spots:
    Downloads, %LOCALAPPDATA% (\\Users\\*\\AppData\\Local\\*), and TEMP.
    AppLocker deny rules WIN over allow rules, so this blocks a downloaded
    portable browser / proxy / VPN even though %PROGRAMFILES% is allowed.

EnforcementMode defaults to **AuditOnly** to honor the "dry-run until the H90
seal" rule — pre-seal it only logs would-be blocks to the event log. The seal
step regenerates with enforcement="Enabled".

Rule GUIDs are derived deterministically (uuid5) from the rule name, so
re-generating and re-importing replaces the same rules instead of duplicating
them (idempotent).
"""

from __future__ import annotations

import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binderconfig as cfg

EVERYONE_SID = "S-1-1-0"
# Fixed namespace so rule GUIDs are stable across regenerations (idempotent import).
_GUID_NS = uuid.UUID("b11de400-0000-4000-8000-000000000004")

# Locations from which execution is denied (deny beats allow in AppLocker).
DENY_PATHS = [
    ("Deny Downloads", r"%OSDRIVE%\Users\*\Downloads\*"),
    ("Deny LocalAppData", r"%OSDRIVE%\Users\*\AppData\Local\*"),
    ("Deny Temp", r"%OSDRIVE%\Windows\Temp\*"),
]

# Default allow locations so the OS + installed software keep running.
ALLOW_PATHS = [
    ("Allow Windows", r"%WINDIR%\*"),
    ("Allow Program Files", r"%PROGRAMFILES%\*"),
]


def _guid(name: str) -> str:
    return "{" + str(uuid.uuid5(_GUID_NS, name)) + "}"


def _path_rule(parent: ET.Element, action: str, name: str, path: str) -> None:
    rule = ET.SubElement(parent, "FilePathRule", {
        "Id": _guid(name), "Name": name,
        "Description": "binder W04 managed rule",
        "UserOrGroupSid": EVERYONE_SID, "Action": action,
    })
    conds = ET.SubElement(rule, "Conditions")
    ET.SubElement(conds, "FilePathCondition", {"Path": path})


def build_tree(approved_apps: list[tuple[str, str]],
               enforcement: str = "AuditOnly") -> ET.ElementTree:
    root = ET.Element("AppLockerPolicy", {"Version": "1"})
    coll = ET.SubElement(root, "RuleCollection",
                         {"Type": "Exe", "EnforcementMode": enforcement})
    # Allow defaults first (order is cosmetic; deny always wins at eval time).
    for name, path in ALLOW_PATHS:
        _path_rule(coll, "Allow", name, path)
    for name, path in sorted(set(approved_apps)):
        _path_rule(coll, "Allow", f"Allow {name}", path)
    for name, path in DENY_PATHS:
        _path_rule(coll, "Deny", name, path)
    return ET.ElementTree(root)


def tree_to_xml(tree: ET.ElementTree) -> str:
    ET.indent(tree, space="  ")
    return ET.tostring(tree.getroot(), encoding="unicode") + "\n"


def build(config_dir=cfg.DEFAULT_CONFIG_DIR, enforcement: str = "AuditOnly") -> str:
    apps = _load_apps(config_dir)
    return tree_to_xml(build_tree(apps, enforcement))


def _load_apps(config_dir) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    path = Path(config_dir) / "approved_apps.txt"
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "|" not in line:
            continue
        name, p = line.split("|", 1)
        out.append((name.strip(), p.strip()))
    return out


def main(argv: list[str]) -> int:
    out_path = Path(argv[1]) if len(argv) > 1 else Path("scratch/applocker.xml")
    enforcement = argv[2] if len(argv) > 2 else "AuditOnly"
    out_path.write_text(build(enforcement=enforcement), encoding="utf-8")
    print(f"W04 wrote AppLocker policy ({enforcement}) -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
