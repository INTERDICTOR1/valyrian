# Valyrian release artifacts

## Windows binaries

Place pre-built, checksummed executables here for the guided installer:

- `binder_wfp.exe`
- `binder_warden.exe`
- `binder_guardian.exe`

## Bundled Python (required for install)

`python/`  -  Windows embeddable CPython **3.12.10** with **cryptography 48.0.1**
and **certifi 2025.4.26** pre-installed. The installer never uses system `python`;
it calls `release/python/python.exe` directly.

## Prebuilt blocklists (required for offline install)

`config/`  -  checksum-verified `blocklist.txt`, `blocklist_enforced.txt`,
`blocklist.lock.json`, and `doh_permitted.txt` (Families DoH backend IPs for offline W07).

Maintainers: after `build_blocklist.py build`, run `build_embedded_python.py --write-sums`.

Verify: `python -c "import installer_logic as il; print(il.verify_binaries('release'))"`

Generate SHA256SUMS after building exes + embedded python:

```powershell
python tools/build_embedded_python.py --write-sums
```

The guided installer verifies hashes when `SHA256SUMS.txt` is present.

Build C++ from source: see `docs/BUILD.md`.
