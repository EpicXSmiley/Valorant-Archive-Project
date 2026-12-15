# VALORANT Archive Project

A personal research and preservation project focused on keeping early VALORANT
client builds (starting with 1.08, mid-2020) playable offline via a local
backend server.

## Approved by Riot Employee GamerDoc who fully supported this project to keep old Valorant from being lost media.

**This is strictly for preservation** — no game files are distributed, no live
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
┌────────────────────────────────────┐
│  VALORANT-Win64-Shipping.exe       │  Archived 1.08 client (not distributed)
│  (UE4 + libcurl/7.55.1-DEV)       │
└──────┬────────┬────────┬───────────┘
       │        │        │
   TLS trust    │   Pin bypass
   (3 paths)    │   (.rdata patch)
       │        │        │
┌──────▼────────▼────────▼───────────┐
│          Local Backend             │  backend.py — single Python process
│  ┌──────────┐ ┌──────────────────┐ │
│  │ Remoting │ │ Game Services    │ │
│  │  :8888   │ │  :8890 (~35 ep) │ │
│  └──────────┘ └──────────────────┘ │
│  ┌──────────────────┐ ┌──────────┐ │
│  │ Config Endpoint  │ │ Stage    │ │
│  │ 127.0.0.2:443    │ │ Auth 443 │ │
│  └──────────────────┘ └──────────┘ │
└────────────────────────────────────┘
```

## TLS Trust Chain

The client has three independent TLS trust paths — all three must work:

1. **libcurl / OpenSSL** — `cacert.pem` and `SSL_CERT_FILE` env var
2. **UE4 FSslModule** — `Engine\Content\Certificates\cacert.pem`
3. **Certificate Pinning** — SPKI SHA-256 hashes for `*.a.pvp.net` compiled
   into the binary (requires runtime `.rdata` patching to bypass)

## Certificate Pin Bypass

The 1.08 client pins public keys for `*.a.pvp.net` domains.  Since we serve
from a local CA, the pins don't match and the SSL handshake fails.

**pin-bypass.py v2.1** handles this by patching three `.rdata` strings at known
RVAs immediately after launching the game process:

| Target | Section | What it does |
|---|---|---|
| `PinnedPublicKeys` (UTF-16LE) | `.rdata` | Nulls the first wchar → UE4 can't load pin config → pin check skipped |
| `sha256//` prefix (ASCII) | `.rdata` | Changes to `sha257//` → curl rejects all pin entries as invalid format |
| `;sha256//` separator (ASCII) | `.rdata` | Same treatment for the multi-pin separator |

### Why not `CREATE_SUSPENDED`?

v2 tried creating the game process suspended and patching before any code ran.
Vanguard's packer (`stub.dll` / `packman`) integrity-checks `.rdata` during
unpack and crashes the process.  v2.1 launches normally and patches within
milliseconds — well before UE4's `FSslModule::Init` reads the pin config.

### Why not patch `.text`?

Vanguard encrypts the entire `.text` section and decrypts pages lazily (on
demand).  An external process can't read the SSL verify callback code until the
game itself executes that code path — at which point it's too late because the
config fetch has already failed.  Patching `.rdata` strings avoids this entirely.

## Repository Structure

```
├── README.md                   This file
├── server/
│   └── backend.py              Local backend server (all 4 listeners)
├── tools/
│   ├── pin-bypass.py           Certificate pin bypass patcher (v2.1)
│   └── Start-VALORANT108-Play.ps1  Launcher script (v5.0)
└── docs/
    ├── version-history.md      Version timeline notes
    ├── pe-analysis.md          PE binary analysis findings
    └── bugs-fixed.md           Bugs encountered and resolved
```

## Requirements

- Windows 10/11 (the archived client is Windows-only)
- Python 3.10+ (tested with 3.13)
- Administrator PowerShell (for hosts file editing and process access)
- The archived VALORANT 1.08 client (not provided — obtain your own archive)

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

### In Progress
- Certificate pin bypass (`.rdata` patching approach — v2.1 testing)
- Reaching the main menu (`loopState` → `MENUS`)

## Legal

This project is for **personal preservation and historical research only**.
No game files, assets, or Riot intellectual property are distributed in this
repository.  The archived client must be obtained independently.  This project
does not interact with any live Riot services in production, and is not usable
for cheating or authentication bypass on modern VALORANT builds.
