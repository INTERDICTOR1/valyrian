#!/usr/bin/env python3
"""
build_embedded_python.py - assemble release/python/ for offline Valyrian installs.

Downloads (maintainer machine, network required once):
  - Official Windows embeddable CPython zip
  - cryptography + dependency wheels (cp312 win_amd64)
  - get-pip.py bootstrap

Pre-installs wheels into Lib/site-packages so end users need no system Python.

Run from repo root:
  python tools/build_embedded_python.py
  python tools/build_embedded_python.py --write-sums   # refresh release/SHA256SUMS.txt
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RELEASE = REPO / "release"
PYTHON_DIR = RELEASE / "python"
WHEELS_DIR = PYTHON_DIR / "wheels"

# Pinned versions (record in release/python/VERSION.json)
PYTHON_VERSION = "3.12.10"
PYTHON_TAG = "312"
CRYPTOGRAPHY_VERSION = "48.0.1"
CERTIFI_VERSION = "2025.4.26"
# Resolved by pip at build time; recorded in VERSION.json
CFFI_VERSION = "2.0.0"
PYCPARSER_VERSION = "3.0"

EMBED_URL = (
    f"https://www.python.org/ftp/python/{PYTHON_VERSION}/"
    f"python-{PYTHON_VERSION}-embed-amd64.zip"
)
GET_PIP_URL = "https://bootstrap.pypa.io/get-pip.py"


def _download_wheels() -> None:
    """Fetch pinned wheels with the maintainer's pip (network once at build time)."""
    WHEELS_DIR.mkdir(parents=True, exist_ok=True)
    for old in WHEELS_DIR.glob("*.whl"):
        old.unlink()
    subprocess.run(
        [
            sys.executable, "-m", "pip", "download",
            "-d", str(WHEELS_DIR),
            f"cryptography=={CRYPTOGRAPHY_VERSION}",
            f"certifi=={CERTIFI_VERSION}",
            "--only-binary", ":all:",
            "--platform", "win_amd64",
            "--python-version", "3.12",
            "--implementation", "cp",
            "--abi", "cp312",
        ],
        check=True,
    )
    # certifi is pure-Python; pip download with --only-binary may skip it.
    subprocess.run(
        [
            sys.executable, "-m", "pip", "download",
            "-d", str(WHEELS_DIR),
            f"certifi=={CERTIFI_VERSION}",
        ],
        check=True,
    )
    whls = list(WHEELS_DIR.glob("*.whl"))
    if not whls:
        raise SystemExit("pip download produced no wheels")
    print(f"[ok] {len(whls)} wheels in {WHEELS_DIR}")


def _download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[skip] {dest.name} already present")
        return
    print(f"[fetch] {url}")
    urllib.request.urlretrieve(url, dest)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_pth(python_dir: Path) -> None:
    pth = python_dir / f"python{PYTHON_TAG}._pth"
    pth.write_text(
        f"python{PYTHON_TAG}.zip\n"
        ".\n"
        "Lib/site-packages\n"
        "\n"
        "import site\n",
        encoding="ascii",
    )


def _bootstrap_pip(python_exe: Path) -> None:
    get_pip = PYTHON_DIR / "get-pip.py"
    _download(GET_PIP_URL, get_pip)
    subprocess.run(
        [str(python_exe), str(get_pip), "--no-warn-script-location"],
        check=True,
        cwd=PYTHON_DIR,
    )


def _install_wheels_offline(python_exe: Path) -> None:
    wheel_paths = sorted(WHEELS_DIR.glob("*.whl"))
    if not wheel_paths:
        raise SystemExit("no wheels in release/python/wheels/")
    subprocess.run(
        [
            str(python_exe), "-m", "pip", "install",
            "--no-index",
            f"--find-links={WHEELS_DIR}",
            f"cryptography=={CRYPTOGRAPHY_VERSION}",
            f"certifi=={CERTIFI_VERSION}",
        ],
        check=True,
        cwd=PYTHON_DIR,
    )


def _verify_import(python_exe: Path) -> None:
    subprocess.run(
        [
            str(python_exe), "-c",
            "import certifi, cryptography; "
            "print(cryptography.__version__, certifi.__version__)",
        ],
        check=True,
        cwd=PYTHON_DIR,
    )


def build() -> None:
    scratch = REPO / "scratch" / "embed_download"
    scratch.mkdir(parents=True, exist_ok=True)

    embed_zip = scratch / f"python-{PYTHON_VERSION}-embed-amd64.zip"
    _download(EMBED_URL, embed_zip)

    if PYTHON_DIR.exists():
        shutil.rmtree(PYTHON_DIR)
    PYTHON_DIR.mkdir(parents=True)
    WHEELS_DIR.mkdir(parents=True)

    with zipfile.ZipFile(embed_zip) as zf:
        zf.extractall(PYTHON_DIR)

    (PYTHON_DIR / "Lib" / "site-packages").mkdir(parents=True, exist_ok=True)
    _write_pth(PYTHON_DIR)

    _download_wheels()

    python_exe = PYTHON_DIR / "python.exe"
    if not python_exe.exists():
        raise SystemExit(f"missing {python_exe}")

    _bootstrap_pip(python_exe)
    _install_wheels_offline(python_exe)
    _verify_import(python_exe)

    version_info = {
        "python_version": PYTHON_VERSION,
        "python_tag": PYTHON_TAG,
        "cryptography_version": CRYPTOGRAPHY_VERSION,
        "certifi_version": CERTIFI_VERSION,
        "cffi_version": CFFI_VERSION,
        "pycparser_version": PYCPARSER_VERSION,
        "platform": "win_amd64",
        "wheels": sorted(p.name for p in WHEELS_DIR.glob("*.whl")),
    }
    (PYTHON_DIR / "VERSION.json").write_text(
        json.dumps(version_info, indent=2) + "\n", encoding="utf-8"
    )
    print(f"[ok] embedded Python {PYTHON_VERSION} + cryptography {CRYPTOGRAPHY_VERSION}")


def write_sha256sums() -> None:
    """Write release/SHA256SUMS.txt for exes + embedded Python anchor files."""
    lines: list[str] = []

    def add(rel: str) -> None:
        p = RELEASE / rel.replace("/", "\\")
        if p.is_file():
            lines.append(f"{_sha256(p)}  {rel.replace(chr(92), '/')}")

    for exe in ("binder_wfp.exe", "binder_warden.exe", "binder_guardian.exe"):
        add(exe)

    add("python/python.exe")
    add(f"python/python{PYTHON_TAG}.dll")
    add(f"python/python{PYTHON_TAG}.zip")
    add(f"python/python{PYTHON_TAG}._pth")
    add("python/VERSION.json")
    for whl in sorted(WHEELS_DIR.glob("*.whl")):
        add(f"python/wheels/{whl.name}")

    crypto_init = PYTHON_DIR / "Lib" / "site-packages" / "cryptography" / "__init__.py"
    if crypto_init.exists():
        add("python/Lib/site-packages/cryptography/__init__.py")

    certifi_pem = PYTHON_DIR / "Lib" / "site-packages" / "certifi" / "cacert.pem"
    if certifi_pem.exists():
        add("python/Lib/site-packages/certifi/cacert.pem")

    for name in (
        "config/blocklist.txt",
        "config/blocklist_enforced.txt",
        "config/blocklist.lock.json",
    ):
        add(name)

    sums_path = RELEASE / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[ok] wrote {sums_path} ({len(lines)} entries)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-sums", action="store_true", help="only refresh SHA256SUMS")
    args = ap.parse_args()
    if args.write_sums:
        write_sha256sums()
        return 0
    build()
    write_sha256sums()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
