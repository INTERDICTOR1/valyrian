# Blocklists

Valyrian ships a **small neutral example blocklist** only. You choose what to block.

## Shipped example (default)

| File | Purpose |
|------|---------|
| `config/blocklist_curated_example.txt` | Seed domains (social / news / common distractions) |
| `config/additions.txt` | Extra domains you add |
| `config/allowlist.txt` | Domains removed from the enforced subset |
| `config/blocklist.txt` | Full merged record (generated) |
| `config/blocklist_enforced.txt` | Subset applied to hosts + browser URLBlocklist |

Default lockfile (`config/blocklist.lock.json`) uses `"source": "local_example"` —
**no remote upstream list is fetched.**

## Rebuild after edits

```powershell
python tools/build_blocklist.py build
python tools/build_blocklist.py sync-release
python tools/build_embedded_python.py --write-sums
```

## Optional: pin a remote list

If you maintain your own plain-text domain list (one domain per line):

```powershell
python tools/build_blocklist.py pin `
  --raw-url https://example.com/my-domains.txt `
  --sha256 <sha256-of-file-bytes>
python tools/build_blocklist.py build
```

`build` verifies the bytes match the pinned hash before merging with local
curated/additions/allowlist files.

## Enforced vs full record

- **Full record** (`blocklist.txt`) — audit log of everything considered blocked.
- **Enforced subset** (`blocklist_enforced.txt`) — what hosts + browser policy apply.
  Keep this list modest (hundreds, not millions of lines) for performance.

DNS resolver blocking (see `config/approved_resolvers.txt`) can complement or
replace large local lists depending on your installer mode.
