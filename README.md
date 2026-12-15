# VALORANT Archive Project

A personal research and preservation project focused on keeping early VALORANT
client builds (starting with 1.08, mid-2020) playable offline via a local
backend server.

## Approved by Riot Employee GamerDoc who fully supported this project to keep old Valorant from being lost media.

**This is strictly for preservation** -- no game files are distributed, no live
Riot services are contacted, and nothing here is usable against modern VALORANT
builds.

---

## What This Does

Runs a **fully local backend** that emulates enough of Riot's game service layer
for the archived 1.08 client to reach its main menu.  Four loopback listeners
stand in for the production servers:

| Listener | Address | Purpose |
|---|---|---|
| Riot Client Remoting | `127.0.0.1:8888` | Client metadata / heartbeat |
| Game Service API | `127.0.0.1:8890` | ~35 game-service endpoints (sessions, inventory, parties, etc.) |
| Config Endpoint | `127.0.0.2:443` | Serves the `Collapsed` service-URL config map |
| Stage Auth Bridge | `127.0.0.1:443` | Proxies auth flow to Riot's stage environment |

All TLS is terminated locally with a self-signed CA that regenerates on each
run (30-day expiry, v07 chain).

## Architecture

```
+-----------------------------------------+
|  VALORANT-Win64-Shipping.exe            |  Archived 1.08 client (not distributed)
|  (UE4 + libcurl/7.55.1-DEV)            |
+------+--------+--------+---------------+
       |        |        |
   TLS trust    |   Pin bypass
   (3 paths)    |   (.rdata patch)
       |        |        |
+------v--------v--------v---------------+
|          Local Backend                  |  backend.py -- single Python process
|  +----------+ +--------------------+   |
|  | Remoting | | Game Services      |   |
|  |  :8888   | |  :8890 (~35 ep)    |   |
|  +----------+ +--------------------+   |
|  +--------------------+ +----------+   |
|  | Config Endpoint    | | Stage    |   |
|  | 127.0.0.2:443      | | Auth 443 |   |
|  +--------------------+ +----------+   |
+-----------------------------------------+
```

## TLS Trust Chain

The client has three independent TLS trust paths -- all three must work:

1. **libcurl / OpenSSL** -- `cacert.pem` and `SSL_CERT_FILE` env var
2. **UE4 FSslModule** -- `Engine\Content\Certificates\cacert.pem`
3. **Certificate Pinning** -- SPKI SHA-256 hashes for `*.a.pvp.net` compiled
   into the binary (requires runtime `.rdata` patching to bypass)

## Certificate Pin Bypass

The 1.08 client pins public keys for `*.a.pvp.net` domains.  Since we serve
from a local CA, the pins don't match and the SSL handshake fails.

**pin-bypass.py v3.1** uses a polling strategy to find a timing window for
patching three `.rdata` strings at known RVAs after the game launches:

| Target | Section | What it does |
|---|---|---|
| `PinnedPublicKeys` (UTF-16LE) | `.rdata` | Nulls the first wchar -- UE4 can't load pin config -- pin check skipped |
| `sha256//` prefix (ASCII) | `.rdata` | Changes to `sha257//` -- curl rejects all pin entries as invalid format |
| `;sha256//` separator (ASCII) | `.rdata` | Same treatment for the multi-pin separator |

### Current Status: Blocked by Vanguard Kernel Driver

After extensive testing (v1 through v3.1), we've confirmed that **Vanguard's
kernel driver blocks all external memory writes to the game process** at every
timing point.  See [docs/vanguard-analysis.md](docs/vanguard-analysis.md) for
the full technical analysis and next steps.

The game **does boot successfully** to the VAL 29 error screen (agent select
background visible), confirming the backend is working -- the remaining blocker
is purely the certificate pin bypass.

### Version History

| Version | Strategy | Outcome |
|---|---|---|
| v1 | Scan `.text` for LEA references at runtime | Failed -- Vanguard encrypts `.text` lazily |
| v2 | `CREATE_SUSPENDED` + patch `.rdata` before resume | Crashed -- packman integrity-checks `.rdata` |
| v2.1 | Normal launch + immediate `.rdata` patch | Patches apply but game crashes ~1-3s later (integrity check during normal startup) |
| v3 | Normal launch + 5s delay, then patch | `.rdata` pages unreadable after delay (PAGE_NOACCESS) |
| v3.1 | Normal launch + 2s delay + 10s polling every 200ms | Pages readable (PAGE_READONLY), but all 51 write attempts fail with error 87 -- kernel driver blocks WriteProcessMemory |

### Why each approach fails

- **Can't patch `.text`**: Vanguard encrypts it; pages decrypt lazily on demand
- **Can't use `CREATE_SUSPENDED`**: packman integrity-checks `.rdata` during unpack and crashes on modification
- **Can't patch immediately**: packman also runs during normal startup; patches are detected within 1-3 seconds
- **Can't patch after delay**: Vanguard's kernel driver intercepts `NtProtectVirtualMemory` at the kernel level, blocking both `VirtualProtectEx` and `WriteProcessMemory` from external processes (error 87 = `ERROR_INVALID_PARAMETER`)

### Next Approaches to Explore

1. **DLL proxy/hijack** -- place a custom DLL that the game loads; patch `.rdata` from INSIDE the process where `VirtualProtect` (internal, not cross-process) may not be blocked
2. **Disk patching** -- modify the `.exe` on disk + patch `stub.dll` to skip the packman integrity check
3. **Network-level interception** -- local HTTPS proxy that terminates TLS before it reaches the game's pinned connection
4. **Import table hooking** -- modify `stub.dll`'s import table to load a custom DLL that runs before the game's main code

## Repository Structure

```
+-- README.md                      This file
+-- server/
|   +-- backend.py                 Local backend server (all 4 listeners)
+-- tools/
|   +-- pin-bypass.py              Certificate pin bypass patcher (v3.1)
|   +-- Start-VALORANT108-Play.ps1 Launcher script (v6.0)
+-- docs/
    +-- vanguard-analysis.md       Deep dive into Vanguard's anti-tamper
    +-- pe-analysis.md             PE binary analysis findings
    +-- bugs-fixed.md              Bugs encountered and resolved
    +-- version-history.md         Version timeline notes
```

## Requirements

- Windows 10/11 (the archived client is Windows-only)
- Python 3.10+ (tested with 3.13)
- Administrator PowerShell (for hosts file editing and process access)
- The archived VALORANT 1.08 client (not provided -- obtain your own archive)

## Quick Start

1. Place your archived 1.08 client at `D:\ValorantPrivate\VALORANT-1.08 Clean\`
2. Place the backend at `D:\VALARCHIVEBACKEND\Valorant Archive\`
3. Start the backend in one Admin PowerShell:
   ```powershell
   cd "D:\VALARCHIVEBACKEND\Valorant Archive"
   py -3.13 backend.py
   ```
4. Launch the game in another Admin PowerShell:
   ```powershell
   cd "D:\VALARCHIVEBACKEND\Valorant Archive"
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\Start-VALORANT108-Play.ps1
   ```

The launcher handles all pre-flight checks (8 total), hosts file management,
trust bundle verification, pin bypass, and game log monitoring.

## Status

### Working (server side complete)
- Full local service chain: remoting (8888), game services (8890), config (127.0.0.2:443), stage auth (127.0.0.1:443)
- CA trust chain: `cacert.pem` patched, `SSL_CERT_FILE` set, `combined-trust.pem` built
- Config endpoint passes the binary's string validation (`https://shared.*.a.pvp.net`) and serves the Collapsed config map
- All ~35 game service endpoints return valid fixture responses
- Launcher handles full lifecycle including hosts cleanup
- Game boots successfully to the platform connection screen (VAL 29 error)

### Remaining Blocker
- Certificate pin bypass -- external memory patching blocked by Vanguard's kernel driver at all timing points
- Need alternative approach (DLL injection, disk patching, or network interception)

## Legal

This project is for **personal preservation and historical research only**.
No game files, assets, or Riot intellectual property are distributed in this
repository.  The archived client must be obtained independently.  This project
does not interact with any live Riot services in production, and is not usable
for cheating or authentication bypass on modern VALORANT builds.
