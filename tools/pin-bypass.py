#!/usr/bin/env python3
"""
VALORANT 1.08 Archive — Certificate Pin Bypass v3 (Delayed Patcher)
======================================================================
Part of the VALORANT Archive / Preservation Project.
Approved by Riot employee GamerDoc for preservation of older builds.

v3 Strategy — delayed post-launch patching:
  Vanguard's packer (packman in stub.dll) runs an integrity check on
  .rdata during its unpack sequence.  Earlier versions patched .rdata
  immediately after CreateProcessW, but packman detected the changes
  and crashed the process ~1-2 seconds later.

  v3 fixes this by WAITING for packman to finish its integrity check
  before patching:

    1. Launch the game NORMALLY (no CREATE_SUSPENDED)
    2. Wait a configurable delay (default 5 seconds) for packman to
       complete its integrity checks on .rdata
    3. Verify the game process is still alive (not crashed)
    4. Patch .rdata — the three pinning strings
    5. Keep monitoring the process so the launcher can find it

  The timing window is wide:
    - packman finishes in ~1-3 seconds (integrity check + .text unpack)
    - FSslModule::Init doesn't run until ~10-15+ seconds into startup
      (after static constructors, UE4 PreInit, engine module loading)
    - So a 5-second delay safely sits between the two

  Three .rdata strings are patched:
    a) "PinnedPublicKeys" (UTF-16LE) — the config property name
       UE4 uses to look up pin hashes. Nulling the first wchar
       makes it an empty string -> lookup returns nothing -> pin
       checking is skipped.
    b) "sha256//" (ASCII) — the prefix used to construct
       CURLOPT_PINNEDPUBLICKEY values for libcurl. Changing it
       to "sha257//" makes curl reject all pin entries.
    c) ";sha256//" (ASCII) — the separator for multiple pins
       in a CURLOPT value. Same treatment.

  Can also run in --attach mode against an already-running process.

Usage:
  # Launch mode (recommended — called by the launcher):
  python pin-bypass.py --launch "D:\\path\\to\\VALORANT-Win64-Shipping.exe" ^
      --working-dir "D:\\path\\to\\game" ^
      --patch-delay 2 ^
      --env SSL_CERT_FILE=D:\\path\\to\\combined-trust.pem ^
      -- ShooterGame -windowed ...

  # Attach mode (manual / debugging):
  python pin-bypass.py --attach

Must be run as Administrator.
"""

import ctypes
import ctypes.wintypes as wt
import struct
import sys
import time
import argparse
import os

# ── Windows API constants ─────────────────────────────────────────────
PROCESS_VM_READ           = 0x0010
PROCESS_VM_WRITE          = 0x0020
PROCESS_VM_OPERATION      = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_SYNCHRONIZE       = 0x00100000
CREATE_SUSPENDED          = 0x00000004
PAGE_READONLY             = 0x02
PAGE_READWRITE            = 0x04
PAGE_EXECUTE_READ         = 0x20
PAGE_EXECUTE_READWRITE    = 0x40
PAGE_NOACCESS             = 0x01
PAGE_GUARD                = 0x100
TH32CS_SNAPPROCESS        = 0x00000002
MEM_COMMIT                = 0x1000
MAX_PATH                  = 260
WAIT_TIMEOUT              = 0x00000102
STILL_ACTIVE              = 259

PROCESS_NAME = "VALORANT-Win64-Shipping.exe"

# ══════════════════════════════════════════════════════════════════════
# Known RVAs from static PE analysis.
# In this binary, VA == file offset for all sections except .stub.
# All three targets are in .rdata (never encrypted by Vanguard).
# ══════════════════════════════════════════════════════════════════════
RDATA_PATCHES = {
    # ── UE4 FSslModule property name ──────────────────────────────────
    # UTF-16LE "PinnedPublicKeys" at RVA 0x04DE27E8.
    # UE4 reads this property to load the SPKI pin hashes for a domain.
    # Nulling the first wchar makes it an empty string → lookup returns
    # nothing → no pins are loaded → verify callback skips pin check.
    "PinnedPublicKeys": {
        "rva": 0x04DE27E8,
        "find": "PinnedPublicKeys".encode("utf-16-le"),
        "patch_offset": 0,
        "patch_bytes": b"\x00\x00",  # null first wchar → empty string
        "description": "UE4 FSslModule pin property name",
    },
    # ── curl pin prefix ───────────────────────────────────────────────
    # ASCII "sha256//" at RVA 0x0549E028.
    # Used to build CURLOPT_PINNEDPUBLICKEY values ("sha256//<hash>").
    # Changing '6' → '7' makes curl reject pins as invalid format.
    "sha256// prefix": {
        "rva": 0x0549E028,
        "find": b"sha256//",
        "patch_offset": 5,       # the '6' in "sha256"
        "patch_bytes": b"7",     # sha256 → sha257
        "description": "curl pin-hash prefix",
    },
    # ── curl pin separator ────────────────────────────────────────────
    # ASCII ";sha256//" near RVA 0x0549E050.
    # Separates multiple pin entries in one CURLOPT value.
    ";sha256// separator": {
        "rva": 0x0549E050,       # search starts here
        "find": b";sha256//",
        "search_window": 32,     # scan this many bytes for the pattern
        "patch_offset": 6,       # the '6' in ";sha256"
        "patch_bytes": b"7",     # ;sha256 → ;sha257
        "description": "curl multi-pin separator",
    },
}

# ── Structures ────────────────────────────────────────────────────────

class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize",              wt.DWORD),
        ("cntUsage",            wt.DWORD),
        ("th32ProcessID",       wt.DWORD),
        ("th32DefaultHeapID",   ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID",        wt.DWORD),
        ("cntThreads",          wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase",      ctypes.c_long),
        ("dwFlags",             wt.DWORD),
        ("szExeFile",           ctypes.c_char * MAX_PATH),
    ]

class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb",              wt.DWORD),
        ("lpReserved",      wt.LPWSTR),
        ("lpDesktop",       wt.LPWSTR),
        ("lpTitle",         wt.LPWSTR),
        ("dwX",             wt.DWORD),
        ("dwY",             wt.DWORD),
        ("dwXSize",         wt.DWORD),
        ("dwYSize",         wt.DWORD),
        ("dwXCountChars",   wt.DWORD),
        ("dwYCountChars",   wt.DWORD),
        ("dwFillAttribute", wt.DWORD),
        ("dwFlags",         wt.DWORD),
        ("wShowWindow",     wt.WORD),
        ("cbReserved2",     wt.WORD),
        ("lpReserved2",     ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput",       wt.HANDLE),
        ("hStdOutput",      wt.HANDLE),
        ("hStdError",       wt.HANDLE),
    ]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess",    wt.HANDLE),
        ("hThread",     wt.HANDLE),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId",  wt.DWORD),
    ]

class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Reserved1",       ctypes.c_void_p),
        ("PebBaseAddress",  ctypes.c_void_p),
        ("Reserved2",       ctypes.c_void_p * 2),
        ("UniqueProcessId", ctypes.c_void_p),
        ("Reserved3",       ctypes.c_void_p),
    ]

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress",       ctypes.c_void_p),
        ("AllocationBase",    ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize",        ctypes.c_size_t),
        ("State",             wt.DWORD),
        ("Protect",           wt.DWORD),
        ("Type",              wt.DWORD),
    ]

# ── Kernel32 / ntdll API ─────────────────────────────────────────────

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
ntdll    = ctypes.WinDLL('ntdll',    use_last_error=True)

kernel32.OpenProcess.restype  = wt.HANDLE
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]

kernel32.CreateProcessW.restype  = wt.BOOL
kernel32.CreateProcessW.argtypes = [
    wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
    wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
]

kernel32.ResumeThread.restype  = wt.DWORD
kernel32.ResumeThread.argtypes = [wt.HANDLE]

kernel32.ReadProcessMemory.restype  = wt.BOOL
kernel32.ReadProcessMemory.argtypes = [
    wt.HANDLE, wt.LPVOID, wt.LPVOID, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]

kernel32.WriteProcessMemory.restype  = wt.BOOL
kernel32.WriteProcessMemory.argtypes = [
    wt.HANDLE, wt.LPVOID, wt.LPVOID, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]

kernel32.VirtualProtectEx.restype  = wt.BOOL
kernel32.VirtualProtectEx.argtypes = [
    wt.HANDLE, wt.LPVOID, ctypes.c_size_t, wt.DWORD,
    ctypes.POINTER(wt.DWORD),
]

kernel32.CloseHandle.restype  = wt.BOOL
kernel32.CloseHandle.argtypes = [wt.HANDLE]

kernel32.CreateToolhelp32Snapshot.restype  = wt.HANDLE
kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]

kernel32.Process32First.restype  = wt.BOOL
kernel32.Process32First.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32)]

kernel32.Process32Next.restype  = wt.BOOL
kernel32.Process32Next.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32)]

kernel32.WaitForSingleObject.restype  = wt.DWORD
kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]

kernel32.VirtualQueryEx.restype  = ctypes.c_size_t
kernel32.VirtualQueryEx.argtypes = [
    wt.HANDLE, wt.LPVOID, ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    ctypes.c_size_t,
]

kernel32.GetExitCodeProcess.restype  = wt.BOOL
kernel32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]

ntdll.NtQueryInformationProcess.restype  = ctypes.c_long  # NTSTATUS
ntdll.NtQueryInformationProcess.argtypes = [
    wt.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
    ctypes.POINTER(ctypes.c_ulong),
]


# ── Helpers ───────────────────────────────────────────────────────────

def log(msg):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    sys.stdout.flush()

def query_memory_protection(handle, address):
    """Query the memory protection of a page. Returns (state, protect) or None."""
    mbi = MEMORY_BASIC_INFORMATION()
    result = kernel32.VirtualQueryEx(
        handle, ctypes.c_void_p(address),
        ctypes.byref(mbi), ctypes.sizeof(mbi),
    )
    if result == 0:
        return None
    return mbi.State, mbi.Protect

def ensure_readable(handle, address, size):
    """
    Make sure a memory region is readable. If it's PAGE_NOACCESS or
    PAGE_GUARD, temporarily change it to PAGE_READONLY.
    Returns the old protection value (to restore later), or None if
    already readable.
    """
    info = query_memory_protection(handle, address)
    if info is None:
        log(f"  VirtualQueryEx failed for 0x{address:016X}")
        return None

    state, protect = info
    base_prot = protect & 0xFF
    modifiers  = protect & 0xFF00
    prot_name = {
        0x01: "PAGE_NOACCESS", 0x02: "PAGE_READONLY", 0x04: "PAGE_READWRITE",
        0x08: "PAGE_WRITECOPY", 0x10: "PAGE_EXECUTE", 0x20: "PAGE_EXECUTE_READ",
        0x40: "PAGE_EXECUTE_READWRITE", 0x80: "PAGE_EXECUTE_WRITECOPY",
    }.get(base_prot, f"0x{base_prot:02X}")
    mod_parts = []
    if modifiers & PAGE_GUARD:   mod_parts.append("PAGE_GUARD")
    if modifiers & 0x200:        mod_parts.append("PAGE_NOCACHE")
    if modifiers & 0x400:        mod_parts.append("PAGE_WRITECOMBINE")
    full_prot = prot_name + ("|" + "|".join(mod_parts) if mod_parts else "")
    state_name = "MEM_COMMIT" if state == MEM_COMMIT else f"0x{state:04X}"
    log(f"  Memory at 0x{address:016X}: state={state_name}, protect={full_prot} (raw=0x{protect:04X})")

    if state != MEM_COMMIT:
        log(f"  Region not committed (state=0x{state:04X})")
        return None

    # Check if readable: base prot has READ and no PAGE_GUARD modifier
    readable_flags = (PAGE_READONLY | PAGE_READWRITE |
                      PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)
    if (base_prot & readable_flags) and not (modifiers & PAGE_GUARD):
        log(f"  Region already readable")
        return None  # already readable

    # Need to change protection to read
    log(f"  Region not readable (protect={full_prot}), changing to PAGE_READWRITE...")
    old_protect = wt.DWORD(0)
    ok = kernel32.VirtualProtectEx(
        handle, ctypes.c_void_p(address), size,
        PAGE_READWRITE, ctypes.byref(old_protect),
    )
    if not ok:
        err = ctypes.get_last_error()
        log(f"  VirtualProtectEx failed (error {err})")
        return None
    log(f"  Changed protection to PAGE_READWRITE (was 0x{old_protect.value:04X})")
    return old_protect.value

def read_memory(handle, address, size):
    buf = ctypes.create_string_buffer(size)
    n = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(address), buf, size, ctypes.byref(n)
    )
    if not ok or n.value == 0:
        err = ctypes.get_last_error()
        log(f"  ReadProcessMemory failed at 0x{address:016X} (error {err})")
        return None
    return buf.raw[: n.value]

def write_memory(handle, address, data):
    buf = ctypes.create_string_buffer(data)
    n = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(
        handle, ctypes.c_void_p(address), buf, len(data), ctypes.byref(n)
    )
    return ok and n.value == len(data)

def get_image_base_from_peb(process_handle):
    """Read ImageBaseAddress from the PEB of a (possibly suspended) process."""
    pbi = PROCESS_BASIC_INFORMATION()
    ret_len = ctypes.c_ulong(0)
    status = ntdll.NtQueryInformationProcess(
        process_handle,
        0,  # ProcessBasicInformation
        ctypes.byref(pbi),
        ctypes.sizeof(pbi),
        ctypes.byref(ret_len),
    )
    if status != 0:
        log(f"NtQueryInformationProcess failed: NTSTATUS 0x{status & 0xFFFFFFFF:08X}")
        return None

    peb_addr = pbi.PebBaseAddress
    if not peb_addr:
        log("PEB address is NULL")
        return None

    # PEB64.ImageBaseAddress is at offset 0x10
    buf = read_memory(process_handle, peb_addr + 0x10, 8)
    if not buf or len(buf) < 8:
        log("Could not read PEB.ImageBaseAddress")
        return None

    return struct.unpack("<Q", buf)[0]

def find_process(name):
    """Find a running process by name. Returns PID or None."""
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == wt.HANDLE(-1).value:
        return None
    pe = PROCESSENTRY32()
    pe.dwSize = ctypes.sizeof(PROCESSENTRY32)
    try:
        if not kernel32.Process32First(snapshot, ctypes.byref(pe)):
            return None
        while True:
            exe = pe.szExeFile.decode("utf-8", errors="ignore").rstrip("\x00")
            if exe.lower() == name.lower():
                return pe.th32ProcessID
            if not kernel32.Process32Next(snapshot, ctypes.byref(pe)):
                break
    finally:
        kernel32.CloseHandle(snapshot)
    return None

def is_process_alive(handle):
    """Check if a process handle is still alive."""
    exit_code = wt.DWORD(0)
    ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
    if not ok:
        return False
    return exit_code.value == STILL_ACTIVE

def try_single_patch(handle, image_base, name, info):
    """
    Attempt to read, verify, and write a single .rdata patch.
    Uses multiple strategies: direct WriteProcessMemory first (it
    internally handles protection changes), then VirtualProtectEx
    fallback.  Returns True on success.
    """
    addr = image_base + info["rva"]
    find_bytes = info["find"]
    window = info.get("search_window", len(find_bytes) + 16)

    # Strategy 1: Try reading directly first (might be readable)
    data = read_memory(handle, addr, window)

    if not data:
        # Strategy 2: Try making it readable with VirtualProtectEx
        saved_prot = ensure_readable(handle, addr, window)
        data = read_memory(handle, addr, window)
        if not data:
            prot_info = query_memory_protection(handle, addr)
            if prot_info:
                state, prot = prot_info
                log(f"  [{name}] cannot read 0x{addr:016X} (prot=0x{prot:04X})")
            else:
                log(f"  [{name}] cannot read 0x{addr:016X} (query failed)")
            return False
    else:
        saved_prot = None

    idx = data.find(find_bytes)
    if idx == -1:
        snippet = " ".join(f"{b:02X}" for b in data[:min(32, len(data))])
        log(f"  [{name}] expected bytes not found at 0x{addr:016X}")
        log(f"           Got: {snippet}")
        return False

    patch_addr = addr + idx + info["patch_offset"]
    patch_data = info["patch_bytes"]

    # Read the original bytes at the patch location
    original = read_memory(handle, patch_addr, len(patch_data))
    if not original:
        log(f"  [{name}] cannot read patch target at 0x{patch_addr:016X}")
        return False

    # Check if already patched
    if original == patch_data:
        log(f"  [{name}] already patched at 0x{patch_addr:016X}")
        return True

    orig_hex = " ".join(f"{b:02X}" for b in original)

    # Strategy A: Try WriteProcessMemory directly (it should handle
    # page protection internally according to MSDN)
    ok = write_memory(handle, patch_addr, patch_data)

    if not ok:
        # Strategy B: Explicitly change protection, then write
        old_protect = wt.DWORD(0)
        vpx_ok = kernel32.VirtualProtectEx(
            handle, ctypes.c_void_p(patch_addr), len(patch_data),
            PAGE_READWRITE, ctypes.byref(old_protect),
        )
        if vpx_ok:
            ok = write_memory(handle, patch_addr, patch_data)
            # Restore protection
            kernel32.VirtualProtectEx(
                handle, ctypes.c_void_p(patch_addr), len(patch_data),
                old_protect.value, ctypes.byref(old_protect),
            )
        else:
            # Strategy C: Try PAGE_EXECUTE_READWRITE in case the region
            # is mapped as executable
            vpx_ok = kernel32.VirtualProtectEx(
                handle, ctypes.c_void_p(patch_addr), len(patch_data),
                PAGE_EXECUTE_READWRITE, ctypes.byref(old_protect),
            )
            if vpx_ok:
                ok = write_memory(handle, patch_addr, patch_data)
                kernel32.VirtualProtectEx(
                    handle, ctypes.c_void_p(patch_addr), len(patch_data),
                    old_protect.value, ctypes.byref(old_protect),
                )

    if ok:
        verify = read_memory(handle, patch_addr, len(patch_data))
        if verify == patch_data:
            new_hex = " ".join(f"{b:02X}" for b in patch_data)
            log(f"  [{name}] PATCHED 0x{patch_addr:016X}  {orig_hex} -> {new_hex}")
            return True
        else:
            log(f"  [{name}] write appeared to succeed but verify mismatch")
    else:
        err = ctypes.get_last_error()
        log(f"  [{name}] write FAILED at 0x{patch_addr:016X} (error {err})")

    return False


def apply_all_patches(handle, image_base):
    """Apply every .rdata patch. Returns count of successes."""
    ok = 0
    for name, info in RDATA_PATCHES.items():
        if try_single_patch(handle, image_base, name, info):
            ok += 1
    return ok


# ── Launch mode ───────────────────────────────────────────────────────

def run_launch_mode(exe_path, game_args, working_dir, env_vars, patch_delay, keep_alive):
    """
    Launch the game normally, then use a window-scanning strategy to
    find the timing gap between packman finishing its integrity check
    and Vanguard's kernel driver locking down memory protection.

    v3.1 Strategy -- polling window finder:
      Vanguard progression after launch:
        t=0-2s : packman unpacks .text, integrity-checks .rdata
                 (pages are PAGE_READWRITE, writes work but integrity
                 check will catch modifications and crash the process)
        t=2-4s : integrity check done; pages transition to PAGE_READONLY
                 (this is our TARGET WINDOW -- packman is done checking
                 but kernel driver may not be blocking writes yet)
        t=4-6s+: kernel driver blocks VirtualProtectEx from external
                 processes, then sets pages to PAGE_NOACCESS

      The patcher polls every 200ms starting at --patch-delay (default
      2s).  On each poll it tries WriteProcessMemory directly (MSDN
      says it handles protection internally).  If the write works and
      the game doesn't crash, we found the window.

    Returns (PID, patch_count).
    """
    # Build full command line
    cmd_line = f'"{exe_path}"'
    if game_args:
        cmd_line += " " + " ".join(game_args)

    log("Launching game process...")
    log(f"  exe : {exe_path}")
    log(f"  cwd : {working_dir}")
    if game_args:
        log(f"  args: {' '.join(game_args[:4])}{'...' if len(game_args) > 4 else ''}")

    # Push environment variables
    for k, v in env_vars.items():
        os.environ[k] = v
        log(f"  env : {k}={v}")

    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()

    ok = kernel32.CreateProcessW(
        exe_path,
        ctypes.create_unicode_buffer(cmd_line),
        None, None,       # security attrs
        False,            # inherit handles
        0,                # normal launch -- no CREATE_SUSPENDED
        None,             # inherit environment
        working_dir,
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    if not ok:
        err = ctypes.get_last_error()
        log(f"ERROR: CreateProcessW failed (error {err})")
        sys.exit(1)

    pid = pi.dwProcessId
    log(f"Game launched -- PID {pid}")

    patched = 0
    try:
        # ── Initial delay: let packman START its integrity check ─────
        log(f"Initial wait {patch_delay}s before starting patch attempts...")
        for i in range(patch_delay):
            time.sleep(1)
            if not is_process_alive(pi.hProcess):
                log(f"ERROR: Game process died during packman init (after {i+1}s)")
                sys.exit(1)
            log(f"  ... {i+1}/{patch_delay}s -- process alive")

        # Read image base from the PEB
        image_base = get_image_base_from_peb(pi.hProcess)
        if not image_base:
            log("ERROR: Could not read image base from PEB")
            sys.exit(1)

        log(f"Image base: 0x{image_base:016X}")

        # ── Polling window finder ────────────────────────────────────
        # Try to patch every 200ms for up to 10 seconds.
        # Log page protection on each attempt to map the timeline.
        poll_interval = 0.2   # seconds between attempts
        max_poll_time = 10.0  # give up after this many seconds of polling
        elapsed = 0.0
        attempt = 0
        total_patches = len(RDATA_PATCHES)
        patched_set = set()   # names of patches that succeeded

        # Use the first patch target as a sentinel to log protection changes
        sentinel_name = list(RDATA_PATCHES.keys())[0]
        sentinel_addr = image_base + RDATA_PATCHES[sentinel_name]["rva"]
        last_prot_logged = None

        log(f"")
        log(f"Starting patch polling (every {int(poll_interval*1000)}ms, max {max_poll_time}s)...")

        while elapsed < max_poll_time and len(patched_set) < total_patches:
            if not is_process_alive(pi.hProcess):
                log(f"  Game process died at t+{patch_delay + elapsed:.1f}s")
                if len(patched_set) > 0:
                    log(f"  Patches applied before crash: {', '.join(patched_set)}")
                    log(f"  Packman likely caught the modification -- need longer initial delay")
                sys.exit(1)

            attempt += 1

            # Log protection changes (only when they change, to reduce noise)
            prot_info = query_memory_protection(pi.hProcess, sentinel_addr)
            if prot_info:
                state, prot = prot_info
                if prot != last_prot_logged:
                    base_prot = prot & 0xFF
                    pname = {
                        0x01: "NOACCESS", 0x02: "READONLY", 0x04: "READWRITE",
                        0x08: "WRITECOPY", 0x20: "EXECUTE_READ",
                        0x40: "EXECUTE_READWRITE",
                    }.get(base_prot, f"0x{base_prot:02X}")
                    guard = " | GUARD" if prot & PAGE_GUARD else ""
                    log(f"  [{elapsed:.1f}s] .rdata protection: {pname}{guard} (raw=0x{prot:04X})")
                    last_prot_logged = prot

            # Try to apply any remaining patches
            for name, info in RDATA_PATCHES.items():
                if name in patched_set:
                    continue
                if try_single_patch(pi.hProcess, image_base, name, info):
                    patched_set.add(name)
                    log(f"  [{elapsed:.1f}s] ++ {name} patched successfully!")

            if len(patched_set) == total_patches:
                break

            time.sleep(poll_interval)
            elapsed += poll_interval

        patched = len(patched_set)

        log("")
        if patched > 0:
            log(f"SUCCESS -- {patched}/{total_patches} patches applied")
            if patched < total_patches:
                missing = [n for n in RDATA_PATCHES if n not in patched_set]
                log(f"  Missing: {', '.join(missing)}")
        else:
            log(f"WARNING -- no patches applied after {attempt} attempts over {elapsed:.1f}s")
            log(f"  Vanguard's kernel driver is blocking all write attempts.")

        # Verify process survived the patching
        time.sleep(1)
        if is_process_alive(pi.hProcess):
            log("Game process is still alive after patching -- packman did NOT crash it!")
        else:
            log("ERROR: Game process died after patching!")
            if patched > 0:
                log("       Packman likely detected the modifications.")
                log(f"       Try increasing --patch-delay (current: {patch_delay})")
            sys.exit(1)

        # ── Keep-alive: stay resident so the launcher can find the game ──
        if keep_alive > 0 and patched > 0:
            log(f"Staying alive for {keep_alive}s so launcher can find the game process...")
            for i in range(keep_alive):
                time.sleep(1)
                if not is_process_alive(pi.hProcess):
                    log(f"Game process exited during keep-alive (after {i+1}s)")
                    sys.exit(1)
            log("Keep-alive complete — game is still running.")

    finally:
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(pi.hProcess)

    return pid, patched


# ── Attach mode ───────────────────────────────────────────────────────

def run_attach_mode(wait_timeout, poll_interval):
    """Attach to an already-running process and patch. Best-effort."""
    log(f"Searching for {PROCESS_NAME} (timeout {wait_timeout}s)...")
    pid = None
    t0 = time.time()
    while time.time() - t0 < wait_timeout:
        pid = find_process(PROCESS_NAME)
        if pid:
            break
        time.sleep(poll_interval)

    if not pid:
        log(f"ERROR: {PROCESS_NAME} not found within {wait_timeout}s")
        sys.exit(1)

    log(f"Found PID {pid}")
    PROCESS_ALL_ACCESS = 0x001FFFFF
    access = PROCESS_ALL_ACCESS
    handle = kernel32.OpenProcess(access, False, pid)
    if not handle:
        log("ERROR: OpenProcess failed — run as Administrator")
        sys.exit(1)

    try:
        image_base = get_image_base_from_peb(handle)
        if not image_base:
            log("ERROR: Could not read image base")
            sys.exit(1)
        log(f"Image base: 0x{image_base:016X}")
        patched = apply_all_patches(handle, image_base)
        if patched > 0:
            log(f"Applied {patched}/{len(RDATA_PATCHES)} patches (attach mode)")
        else:
            log("WARNING: No patches applied")
            sys.exit(1)
    finally:
        kernel32.CloseHandle(handle)

    return pid, patched


# ── Main ──────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="VALORANT 1.08 Archive — Certificate Pin Bypass v3",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--launch", metavar="EXE",
        help="Path to game exe — launches, waits for packman, then patches",
    )
    mode.add_argument(
        "--attach", action="store_true",
        help="Attach to already-running process (best-effort)",
    )
    parser.add_argument("--working-dir", default=None)
    parser.add_argument(
        "--patch-delay", type=int, default=2,
        help="Seconds to wait after launch before polling (default: 2). "
             "Lets packman start its .rdata integrity check before we begin "
             "scanning for the write window.",
    )
    parser.add_argument(
        "--keep-alive", type=int, default=10,
        help="Seconds to stay alive after patching (default: 10). "
             "Keeps the game process discoverable by the launcher.",
    )
    parser.add_argument(
        "--env", action="append", default=[], metavar="KEY=VALUE",
        help="Set an env var before creating the process (repeatable)",
    )
    parser.add_argument("--wait-timeout", type=int, default=30)
    parser.add_argument("--poll-interval", type=float, default=0.5)

    # Everything after "--" goes to the game
    if "--" in sys.argv:
        split = sys.argv.index("--")
        our_argv = sys.argv[1:split]
        game_args = sys.argv[split + 1:]
    else:
        our_argv = sys.argv[1:]
        game_args = []

    args = parser.parse_args(our_argv)

    env_vars = {}
    for e in args.env:
        if "=" in e:
            k, v = e.split("=", 1)
            env_vars[k] = v

    print("=" * 65)
    print("  VALORANT 1.08 Archive — Certificate Pin Bypass v3")
    print("  Preservation Project — Delayed Memory Patcher")
    print("=" * 65)
    print()

    if args.launch:
        exe = os.path.abspath(args.launch)
        if not os.path.isfile(exe):
            log(f"ERROR: not found: {exe}")
            sys.exit(1)
        cwd = args.working_dir or os.path.dirname(exe)
        pid, patched = run_launch_mode(
            exe, game_args, cwd, env_vars,
            args.patch_delay, args.keep_alive,
        )
    else:
        pid, patched = run_attach_mode(args.wait_timeout, args.poll_interval)

    print()
    if patched > 0:
        print("=" * 65)
        print("  Pin bypass active — game process is running")
        print(f"  PID {pid}  |  {patched} patch(es) applied to .rdata")
        print("=" * 65)
    else:
        print("=" * 65)
        print("  WARNING: No patches applied — pin bypass may fail")
        print("=" * 65)
        sys.exit(1)


if __name__ == "__main__":
    main()
