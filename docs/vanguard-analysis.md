# Vanguard Anti-Tamper Analysis

Deep technical analysis of Vanguard's anti-tamper protections as they affect
the VALORANT 1.08 archived client.  All findings are from runtime experiments
with the preservation project's local backend.

---

## Overview

Vanguard's anti-tamper for the 1.08 build has three layers that protect the
game process from external modification:

1. **Packer encryption** -- `.text` section encrypted on disk, decrypted lazily at runtime
2. **Integrity checking** -- packman verifies `.rdata` checksums during unpack
3. **Kernel driver protection** -- blocks `VirtualProtectEx` and `WriteProcessMemory` from external processes

These three layers overlap in time, leaving **no window** for external memory
patching.

---

## Layer 1: Packer Encryption (stub.dll / packman)

The game binary (`VALORANT-Win64-Shipping.exe`, ~116 MB) has only one import:
`packman` from `stub.dll`.  On launch, `packman` is the entry point.

- The `.text` section is fully encrypted on disk (high entropy throughout)
- Pages are decrypted **lazily** -- only when the CPU first accesses them
- This means you cannot scan `.text` for code patterns from an external process;
  the pages containing the SSL verify callback are only decrypted when the game
  actually executes the config fetch code path

**Implication**: Runtime `.text` patching is not viable.  You'd have to find the
instructions you want to patch in encrypted data, which is not feasible.

---

## Layer 2: Integrity Checking

During the unpack/initialization phase, `packman` checksums the `.rdata`
section.  If any bytes have been modified, the process crashes immediately
with "System Error: A critical error has occurred."

### Evidence

- **v2 (CREATE_SUSPENDED)**: Process created suspended, 2/3 `.rdata` patches
  applied successfully, process resumed, crashed within milliseconds -- before
  UE4 logging even started
- **v2.1 (immediate patch)**: Process launched normally, all 3 patches applied
  within ~100ms of CreateProcessW.  Process crashed ~1-3 seconds later with the
  same System Error dialog

### Timing

packman's integrity check runs during the first ~2 seconds after launch.  Any
`.rdata` modifications present during this window are detected.

---

## Layer 3: Kernel Driver Memory Protection

After packman finishes (approximately t=2s after launch), Vanguard's kernel
driver activates memory protection for the game process.

### What it blocks

- `VirtualProtectEx` from external processes -- returns `ERROR_INVALID_PARAMETER` (87)
- `WriteProcessMemory` from external processes -- also returns error 87
  (WriteProcessMemory internally calls `NtProtectVirtualMemory` to change page
  protection before writing; the kernel driver intercepts this syscall)

### Evidence from v3.1 Polling Run

The v3.1 patcher polls every 200ms starting at t=2s, attempting writes for
10 seconds.  Results from a full run:

```
t=2.0s: .rdata pages are PAGE_READONLY
        WriteProcessMemory fails (error 87)
t=2.2s: PAGE_READONLY, write fails (error 87)
t=2.4s: PAGE_READONLY, write fails (error 87)
...
t=12.0s: PAGE_READONLY, write fails (error 87)
```

- **51 write attempts** across 10 seconds
- **0 successes**
- Page protection stayed `PAGE_READONLY` the entire time (never transitioned
  to `PAGE_NOACCESS` as seen in earlier tests with longer initial delays)
- Error 87 on every attempt, confirming the kernel driver is intercepting
  the syscall

### Key Finding

In v2.1 (immediate patch at t~0), `WriteProcessMemory` **succeeded** -- the
patches were applied.  The kernel driver's write blocking must engage very
early (within the first ~2 seconds), at the same time as or slightly before
the integrity check completes.

This means:
- **Before t=~2s**: Writes work, but integrity check detects modifications and crashes the process
- **After t=~2s**: Integrity check is done, but kernel driver blocks all writes

There is **no timing window** between these two protections.

---

## Page Protection Timeline

Based on all test runs combined:

```
t=0.0s  CreateProcessW returns
        .rdata: PAGE_READWRITE (mapped but not yet checked)
        Writes: WORK (but integrity check will catch them)
        
t=0-2s  packman running: decrypting .text, checksumming .rdata
        .rdata: transitions from READWRITE to READONLY
        Writes: May work but modifications detected by checksum
        
t=~2s   packman finishes; kernel driver engages
        .rdata: PAGE_READONLY (locked)
        Writes: BLOCKED (error 87 on all strategies)
        VirtualProtectEx: BLOCKED (error 87)
        
t=2-12s+  Steady state
          .rdata: PAGE_READONLY (never changes again)
          Writes: permanently blocked from external processes
```

---

## Alternative Approaches

Since external memory patching is completely blocked, the pin bypass needs
a fundamentally different approach:

### 1. DLL Proxy / Hijack (Most Promising)

Place a custom DLL that the game loads during startup.  From **inside** the
process, `VirtualProtect` (not the cross-process `VirtualProtectEx`) may not
be blocked by the kernel driver, since it's the game process itself making the
call.

Candidates for DLL proxying:
- A system DLL that the game imports indirectly (e.g., `winhttp.dll`, `winmm.dll`)
- A UE4 plugin DLL if the engine loads from a known path
- `version.dll` -- commonly used for DLL proxying

The DLL would:
1. Load normally (forwarding all original exports to the real DLL)
2. Wait for packman to finish its integrity check (~2s)
3. Call `VirtualProtect` (internal) to make `.rdata` writable
4. Apply the three pin bypass patches
5. Restore page protection

### 2. Disk Patching + Integrity Check Bypass

Modify the `.exe` on disk to change the pinning strings, then also patch
`stub.dll` to skip packman's `.rdata` integrity check.  This requires:
- Finding the checksum comparison in `stub.dll` and NOPing it
- Ensuring Vanguard doesn't also check `stub.dll` integrity

### 3. Network-Level Interception

Instead of patching the binary at all, intercept the TLS connection at the
network layer:
- Local HTTPS proxy (e.g., mitmproxy) that terminates TLS before the game's
  pinned connection
- DNS + transparent proxy that presents a certificate the game would accept
- This would require the proxy's certificate to match the pinned SPKI hash,
  which is the problem we're trying to solve -- so this approach may be circular

### 4. Import Table Hooking

Modify `stub.dll`'s import table to also load a custom DLL.  Since `stub.dll`
(and specifically `packman`) is the first code to run, the custom DLL's
`DllMain` would execute before packman.  This could:
- Hook `NtProtectVirtualMemory` to allow our later patches
- Or set up a delayed callback that patches `.rdata` after packman finishes

---

## Binary Details

**VALORANT-Win64-Shipping.exe**:
- Size: 121,770,944 bytes (~116 MB)
- Format: PE64 (x86-64)
- Default image base: `0x140000000` (ASLR active)
- Sections: `.text` (encrypted), `.rdata`, `.data`, `.pdata`, `.rodata`,
  `_RDATA`, `.rsrc`, `.reloc`, `.stub`
- VA == file offset for all sections EXCEPT `.stub`
  (VA=`0x0761D000`, Raw=`0x07319000`)
- Single import: `packman` from `stub.dll`

**Patch targets in .rdata**:

| String | RVA | Encoding | Patch |
|---|---|---|---|
| `PinnedPublicKeys` | `0x04DE27E8` | UTF-16LE | Null first wchar |
| `sha256//` | `0x0549E028` | ASCII | Change `6` to `7` |
| `;sha256//` | `~0x0549E050` | ASCII | Change `6` to `7` |
