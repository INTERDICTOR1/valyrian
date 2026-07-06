# Building from source

Release installs should use **pre-built, checksummed binaries** in `release/`. Build
from source if you audit the code or lack a release artifact.

## Embedded Python (installer runtime; no system Python on target machine)

End-user installs use **bundled** CPython in `release/python/`  -  not a system
Python install. Maintainers assemble it once (network required) with:

```powershell
python tools/build_embedded_python.py
```

This downloads and extracts the official **Windows embeddable** package, enables
`import site` in `python312._pth`, vendors wheels under `release/python/wheels/`,
pre-installs `cryptography` and `certifi` into `Lib/site-packages`, and refreshes
`release/SHA256SUMS.txt`.

### Pinned versions (see `release/python/VERSION.json`)

| Component | Version |
|-----------|---------|
| CPython (embeddable, win_amd64) | **3.12.10** |
| cryptography wheel | **48.0.1** (`cp311-abi3-win_amd64`) |
| certifi wheel | **2025.4.26** (Mozilla CA bundle for HTTPS in embeddable Python) |
| cffi (dependency) | **2.0.0** |
| pycparser (dependency) | **3.0** |

### Checksums

`release/SHA256SUMS.txt` lists the three `.exe` files, anchor paths under
`python/` (interpreter, `_pth`, wheels, installed packages), and the prebuilt
blocklists under `release/config/`:
`blocklist.txt`, `blocklist_enforced.txt`, `blocklist.lock.json`.

The guided installer calls `installer_logic.verify_binaries()` at preflight,
which verifies hashes **and** runs `import certifi; import cryptography; import timelock`
using only `release/python/python.exe`, and confirms blocklist file hashes.

### Prebuilt blocklists (offline install default)

End-user installs use **checksum-verified** blocklists in `release/config/`.
The guided installer copies them into `config/` and `$InstallDir/config/` with
**no network** on the default path.

Maintainers refresh upstream and cut a new release with:

```powershell
python tools/build_blocklist.py pin      # network: new upstream SHA
python tools/build_blocklist.py build    # network: refetch + merge + sync release/config/
python tools/build_embedded_python.py --write-sums
```

Or sync an already-built `config/` without refetch:

```powershell
python tools/build_blocklist.py sync-release
python tools/build_embedded_python.py --write-sums
```

During install, **refresh from upstream** is opt-in only (typed confirmation
`REFRESH BLOCKLIST FROM UPSTREAM`); it is the only guided-install step that
needs internet besides optional maintainer tooling.

### Offline wheel repair

If `Lib/site-packages` is missing but wheels are present, the installer can
bootstrap with:

```text
release/python/python.exe -m pip install --no-index --find-links=release/python/wheels cryptography certifi
```

Pre-built installs ship with site-packages already populated.

## Requirements

- Windows 10/11 x64
- Visual Studio 2022+ with "Desktop development with C++" (build from source only)
- Windows SDK 10.0.26100+ (or current)
- Python 3.12+ on the **maintainer** machine only (`tools/build_embedded_python.py`)

## Binaries

### `binder_wfp.exe`

```bat
cl /EHsc /std:c++17 /DUNICODE /D_UNICODE /Foscratch\ ^
   src\wfp\wfp_filters.cpp src\wfp\wfp_main.cpp ^
   /Fe:release\binder_wfp.exe ^
   fwpuclnt.lib ole32.lib rpcrt4.lib ws2_32.lib
```

### `binder_warden.exe`

```bat
cl /EHsc /std:c++17 /DUNICODE /D_UNICODE /Foscratch\ ^
   src\warden\warden.cpp src\warden\firefox_policy.cpp ^
   src\wfp\wfp_filters.cpp ^
   /Fe:release\binder_warden.exe ^
   fwpuclnt.lib ole32.lib rpcrt4.lib advapi32.lib ws2_32.lib
```

### `binder_guardian.exe`

```bat
cl /EHsc /std:c++17 /DUNICODE /D_UNICODE /Foscratch\ ^
   src\warden\guardian.cpp src\wfp\wfp_filters.cpp ^
   /Fe:release\binder_guardian.exe ^
   fwpuclnt.lib ole32.lib rpcrt4.lib advapi32.lib ws2_32.lib
```

**Verify:** Check file size and timestamp changed after each build. A space in `/Fo scratch\`
breaks the link (see TROUBLESHOOTING #5).

## Checksums

After building:

```powershell
certutil -hashfile release\binder_wfp.exe SHA256
certutil -hashfile release\binder_warden.exe SHA256
certutil -hashfile release\binder_guardian.exe SHA256
```

Write `release/SHA256SUMS.txt`:

```
<hex64>  binder_wfp.exe
<hex64>  binder_warden.exe
<hex64>  binder_guardian.exe
```

The guided installer verifies these when present.

## Generate layer artifacts (no admin)

```powershell
python src/gen/wfp_spec.py scratch/wfp_spec.json
python src/gen/policy_gen.py scratch/browser_policy.reg
python src/gen/firefox_policy_gen.py scratch/firefox_policies.json scratch/firefox_policy.reg
python src/gen/hosts_gen.py scratch/hosts.binder
python tools/build_blocklist.py build
```

## Offline tests

```powershell
python tests/run_offline.py
```

## Legacy paths

Older docs reference `windows/wfp/` and `windows/warden/`. Canonical source is `src/`.
Install scripts search `release/`, then `src/`, then `windows/` for binaries.

## Python-only components

No compile step:

- `src/timelock/timelock.py`
- `src/gen/*.py`
- `tools/build_blocklist.py`
- `installer/installer_logic.py`
