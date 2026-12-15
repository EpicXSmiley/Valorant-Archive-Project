# Bugs Encountered & Resolved

Chronological log of issues hit during development and their fixes.

---

## Bug 1 — PE Import Table Parsing Crash

**Symptom**: Analysis code crashed when parsing imports, assuming RVA == file
offset.

**Root Cause**: The import directory is at RVA `0x0761D044` which maps to the
`.stub` section — the only section where VA != raw file offset
(VA=`0x0761D000`, Raw=`0x07319000`).

**Fix**: Implemented proper `rva_to_file()` conversion that maps through the
section table.

---

## Bug 2 — No String Cross-References in `.text`

**Symptom**: Exhaustive search for LEA/MOV references to pinning-related strings
returned 0 results.

**Root Cause**: The entire `.text` section is encrypted on disk by Vanguard's
packer. No code is readable until `packman` decrypts it at runtime.

**Fix**: Shifted strategy from code patching to data/string patching in `.rdata`
(which is never encrypted).

---

## Bug 3 — Config Endpoint URL Validation

**Symptom**: Game rejected the config endpoint URL.

**Root Cause**: Binary validation requires the URL to start with
`https://shared.` and end with `.a.pvp.net`. Our original URL didn't match.

**Fix**: Changed config endpoint to `https://shared.valarchive.a.pvp.net` with
hosts file pointing it to `127.0.0.2`.

---

## Bug 4 — Server Certificate Missing SAN

**Symptom**: TLS handshake failed hostname verification for
`shared.valarchive.a.pvp.net`.

**Root Cause**: The server certificate's Subject Alternative Names didn't include
the config endpoint hostname.

**Fix**: Added `shared.valarchive.a.pvp.net` to the SAN list in the v07 cert
(backend v4.8+).

---

## Bug 5 — Pin Bypass v1 Failed (Lazy Page Decryption)

**Symptom**: Runtime patcher found `sha256//` in `.rdata` but no LEA references
to it in `.text`. Entropy check showed some `.text` pages decrypted, but the
pinning code pages were still encrypted.

**Root Cause**: Vanguard decrypts `.text` pages **lazily** (on demand), not all
at once. The patcher's entropy sampling hit decrypted pages at 4 specific
offsets, but the pages containing the SSL verify callback and its references to
the pinning strings were NOT yet decrypted — those pages only get decrypted when
the game executes the config fetch code path, which is too late.

**Fix**: Abandoned the `.text`-scanning approach entirely. v2 patches `.rdata`
strings directly at known RVAs — no `.text` access needed.

---

## Bug 6 — Pin Bypass v2 Crash (CREATE_SUSPENDED + Integrity Check)

**Symptom**: Game process created SUSPENDED, `.rdata` patches applied
successfully (2/3), process resumed, then immediately crashed with "System Error:
A critical error has occurred and the process must be terminated" — before UE4
logging even started.

**Root Cause**: Vanguard's `packman` function in `stub.dll` integrity-checks
`.rdata` during the unpack/initialization phase. Modifications made while the
process was suspended were detected, causing an immediate crash.

**Fix**: v2.1 — launch the game normally (no `CREATE_SUSPENDED`) and patch
`.rdata` immediately after `CreateProcessW` returns. The race is easy to win:
`.rdata` is mapped and readable within milliseconds, while UE4's
`FSslModule::Init` doesn't run until seconds into startup (after packman
finishes, static constructors run, and engine init begins).

---

## Bug 7 — Launcher Argument Quoting

**Symptom**: Pin bypass patcher failed with `unrecognized arguments:
Archive\local-cert\...` — the space in the path `Valorant Archive` was splitting
the `--env SSL_CERT_FILE=...` value into two arguments.

**Root Cause**: PowerShell's `Start-Process -ArgumentList` wasn't quoting the
env var value that contained a space.

**Fix**: Wrapped the `--env` value in escaped quotes:
`('"SSL_CERT_FILE=' + $trustBundle + '"')`.

---

## Bug 8 — Third Patch RVA Mismatch

**Symptom**: The `;sha256//` separator patch at RVA `0x0549E05C` found
`256//` (tail of a nearby string) instead of `;sha256//`.

**Root Cause**: The separator string is at a slightly different position than
calculated from static analysis — possibly alignment or a neighboring string
boundary.

**Fix**: Added a `search_window` parameter to the patcher's verify-and-patch
function. The separator patch now searches a 32-byte window around the expected
RVA instead of checking the exact offset.
