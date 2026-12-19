#!/usr/bin/env python3
"""Auto-patcher for Voicemeeter Potato 3.1.2.2 (64-bit, Windows).

Supports only the original build whose SHA-256 is ORIGINAL_SHA256. The patcher:
  * disables the automatic "Still Evaluating" evaluation popup;
  * redirects the executable's self-hash check to a preserved .orig backup,
    via a small code-cave stub, so startup integrity checks and encrypted
    resource/key derivation keep passing;
  * applies small main-window status-label customizations.

Usage (from an Administrator terminal, or accept the UAC prompt):
    python patcher.py
    python patcher.py --check
    python patcher.py --restore
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import List, NamedTuple, Optional

DEFAULT_EXE = Path(r"C:\Program Files (x86)\VB\Voicemeeter\voicemeeter8x64.exe")
ORIGINAL_SHA256 = "738c876013eaa7ef09c42c4f156b68fbe98a8eb702160ec920d855ce2e8fb2bd"
PATCHED_SHA256 = "a4f822d8919adc963756fd027607a791090aa8a54ebc43d0a269d55af89735c8"

# Patch 1: automatic evaluation popup gate (RVA 0x2598E)
POPUP_OFFSET = 0x24D8E
POPUP_OLD = b"\x7d\x0f"
POPUP_NEW = b"\x90\x90"

# Patch 2: call 0x10000 -> stub that points the self-hash at the .orig backup
HASH_CALL_OFFSET = 0x1201AB          # RVA 0x120DAB
HASH_CALL_OLD = b"\xe8\x50\xf2\xee\xff"
HASH_CALL_SITE_RVA = 0x120DAB
HASH_FUNCTION_RVA = 0x10000
STUB_RVA = 0x1352FE                  # verified mapped r-x cave at end of .text
STUB_OFFSET = 0x1346FE
CAVE_CAPACITY = 0x102                # bytes from RVA 0x1352FE to raw .text end

# Patch 3: main-window status label data (lines 1 and 2)
STATUS1_OFFSET = 0x147CF0            # RVA 0x1494F0
STATUS1_OLD = bytes.fromhex("556e7265676973746572656400000000")
STATUS1_NEW = bytes.fromhex("50617463686564206279000000000000")

STATUS2_OFFSET = 0x13677B            # RVA 0x137F7B, unused zero padding in .rdata
STATUS2_RVA = 0x137F7B
STATUS2_TEXT = bytes.fromhex("41657468657269737a6b00")
STATUS2_OLD = b"\x00" * 16
STATUS2_NEW = STATUS2_TEXT + b"\x00" * (16 - len(STATUS2_TEXT))

# Patch 4: second status line draw block (RVA 0x1206F0..0x12072D)
DRAW_OFFSET = 0x11FAF0
DRAW_RVA = 0x1206F0
DRAW_LEN = 62
DRAW_OLD = bytes.fromhex(
    "4883c9ff48b86c6963656e736500488d7c24404c8d4c24304889442440"
    "33c0488d542440f2aec74424202100000048f7d14c8d41ff488bceff156a610100"
)
DRAW_TEXT_SLOT_RVA = 0x136898        # DrawTextA IAT entry used by the original block


class PatchError(RuntimeError):
    pass


class Patch(NamedTuple):
    name: str
    offset: int
    old: bytes
    new: bytes


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def encode_ansi_path(path: Path) -> bytes:
    try:
        return str(path).encode("mbcs") + b"\x00"
    except Exception as exc:  # pragma: no cover - non-Windows/odd code page
        raise PatchError("Backup path cannot be encoded as ANSI: %s" % path) from exc


def build_hash_stub(backup: Path) -> bytes:
    path_bytes = encode_ansi_path(backup)
    path_rva = STUB_RVA + 12
    lea_rcx = b"\x48\x8d\x0d" + struct.pack("<i", path_rva - (STUB_RVA + 7))
    jmp_hash = b"\xe9" + struct.pack("<i", HASH_FUNCTION_RVA - (STUB_RVA + 12))
    stub = lea_rcx + jmp_hash + path_bytes
    if len(stub) > CAVE_CAPACITY:
        raise PatchError(
            "Backup path is too long for the code cave (%d > %d bytes)"
            % (len(stub), CAVE_CAPACITY)
        )
    return stub


def build_draw_code() -> bytes:
    code = bytearray()

    def rva() -> int:
        return DRAW_RVA + len(code)

    def emit(data: bytes) -> None:
        code.extend(data)

    pos = rva()
    emit(b"\x0f\x10\x05" + struct.pack("<i", STATUS2_RVA - (pos + 7)))

    emit(b"\x0f\x11\x44\x24\x40")              # movups [rsp+0x40], xmm0
    emit(b"\x48\x8d\x7c\x24\x40")              # lea rdi, [rsp+0x40]
    emit(b"\x31\xc0")                          # xor eax, eax
    emit(b"\x48\x83\xc9\xff")                  # or rcx, -1
    emit(b"\xf2\xae")                          # repne scasb
    emit(b"\x48\x8d\x54\x24\x40")              # lea rdx, [rsp+0x40]
    emit(b"\x4c\x8d\x4c\x24\x30")              # lea r9, [rsp+0x30]
    emit(b"\x48\xf7\xd1")                      # not rcx
    emit(b"\x4c\x8d\x41\xff")                  # lea r8, [rcx-1]
    emit(b"\xc7\x44\x24\x20\x21\x00\x00\x00")  # mov dword [rsp+0x20], 0x21
    emit(b"\x48\x8b\xce")                      # mov rcx, rsi

    pos = rva()
    emit(b"\xff\x15" + struct.pack("<i", DRAW_TEXT_SLOT_RVA - (pos + 6)))

    if len(code) > DRAW_LEN:
        raise PatchError("Generated status draw block is too long")
    code.extend(b"\x90" * (DRAW_LEN - len(code)))
    return bytes(code)


def build_patch_plan(backup: Path) -> List[Patch]:
    stub = build_hash_stub(backup)
    call_new = b"\xe8" + struct.pack("<i", STUB_RVA - (HASH_CALL_SITE_RVA + 5))
    draw_new = build_draw_code()
    return [
        Patch("automatic popup gate", POPUP_OFFSET, POPUP_OLD, POPUP_NEW),
        Patch("self-hash redirect call", HASH_CALL_OFFSET, HASH_CALL_OLD, call_new),
        Patch("self-hash stub + backup path", STUB_OFFSET, b"\x00" * len(stub), stub),
        Patch("status line 1", STATUS1_OFFSET, STATUS1_OLD, STATUS1_NEW),
        Patch("status line 2 string", STATUS2_OFFSET, STATUS2_OLD, STATUS2_NEW),
        Patch("status draw block", DRAW_OFFSET, DRAW_OLD, draw_new),
    ]


def apply_plan(source: bytes, plan: List[Patch]) -> bytes:
    data = bytearray(source)
    for patch in plan:
        if len(patch.old) != len(patch.new):
            raise PatchError("Internal error: patch size mismatch for %s" % patch.name)
        actual = bytes(data[patch.offset:patch.offset + len(patch.old)])
        if actual != patch.old:
            raise PatchError(
                "%s: unexpected bytes at 0x%X (got %s, expected %s)"
                % (patch.name, patch.offset, actual[:16].hex(), patch.old[:16].hex())
            )
        data[patch.offset:patch.offset + len(patch.new)] = patch.new
    return bytes(data)


def matches_patched_markers(data: bytes, plan: List[Patch]) -> bool:
    return all(
        bytes(data[p.offset:p.offset + len(p.new)]) == p.new for p in plan
    )


def wait_for_unlocked(exe: Path, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    last_exc: Optional[Exception] = None
    while time.monotonic() < deadline:
        try:
            with exe.open("r+b"):
                return
        except PermissionError as exc:
            last_exc = exc
            time.sleep(0.25)
    raise PatchError(
        "Exe is still locked or not writable (%s). Close Voicemeeter and run "
        "the patcher again." % last_exc
    )


def write_atomic(exe: Path, content: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(
        prefix=exe.name + ".", suffix=".tmp", dir=str(exe.parent)
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.replace(tmp_name, exe)
        except PermissionError:
            # Some setups refuse rename-over-existing; fall back to in-place write.
            with exe.open("r+b") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.unlink(tmp_name)
    except Exception as exc:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise PatchError("Failed to write exe: %s" % exc) from exc


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated(argv: List[str]) -> None:
    params = subprocess.list2cmdline(
        [os.path.abspath(__file__), *argv, "--no-elevate"]
    )
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    from ctypes import wintypes

    func = shell32.ShellExecuteW
    func.argtypes = [
        wintypes.HWND,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_int,
    ]
    func.restype = wintypes.HINSTANCE
    rc = func(None, "runas", sys.executable, params, str(Path(__file__).resolve().parent), 1)
    if (rc or 0) <= 32:
        raise PatchError(
            "UAC elevation failed (ShellExecuteW=%s). Run this script from an "
            "Administrator terminal instead." % rc
        )


def find_voicemeeter_windows() -> List[int]:
    if os.name != "nt":
        return []
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    found: List[int] = []

    @enum_proc
    def callback(hwnd, _lparam):
        buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, buf, 256)
        if buf.value.startswith("VBCABLE0Voicemeeter0MainWindow0"):
            found.append(hwnd)
        return True

    user32.EnumWindows(callback, 0)
    return found


def stop_voicemeeter(timeout: float = 8.0) -> int:
    if os.name != "nt":
        return 0
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL

    windows = find_voicemeeter_windows()
    if not windows:
        return 0
    for hwnd in windows:
        user32.PostMessageW(hwnd, 0x0016, 1, 0)  # WM_ENDSESSION (graceful exit)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.2)
        if not find_voicemeeter_windows():
            return len(windows)
    raise PatchError(
        "Voicemeeter is still running. Close it from the tray (Exit) and retry."
    )


def print_backup_note(backup: Path) -> None:
    print("[!] Do not delete the backup: %s" % backup)
    print("    The .orig file must stay next to the exe (used for the self-hash at startup).")


def cmd_check(exe: Path, backup: Path) -> int:
    print("Exe    : %s" % exe)
    if not exe.is_file():
        print("State  : NOT FOUND")
        return 1
    data = exe.read_bytes()
    print("SHA256 : %s" % sha256_bytes(data))
    try:
        plan = build_patch_plan(backup)
        if sha256_bytes(data) == ORIGINAL_SHA256:
            state = "ORIGINAL (not patched)"
        elif matches_patched_markers(data, plan):
            state = "PATCHED (v-potato-patcher)"
        else:
            state = "UNKNOWN / unsupported version"
    except PatchError as exc:
        state = "UNKNOWN (%s)" % exc
    print("State  : %s" % state)
    if backup.is_file():
        backup_hash = sha256_file(backup)
        print("Backup : PRESENT (%s)%s" % (
            backup_hash,
            " [valid]" if backup_hash == ORIGINAL_SHA256 else " [not original 3.1.2.2]",
        ))
    else:
        print("Backup : MISSING (%s)" % backup)
    return 0


def cmd_restore(exe: Path, backup: Path) -> int:
    if not backup.is_file():
        raise PatchError("Backup not found: %s" % backup)
    backup_data = backup.read_bytes()
    if sha256_bytes(backup_data) != ORIGINAL_SHA256:
        raise PatchError("Backup is not the supported original 3.1.2.2 build")
    if not exe.is_file():
        raise PatchError("Exe not found: %s" % exe)
    wait_for_unlocked(exe)
    write_atomic(exe, backup_data)
    if sha256_file(exe) != ORIGINAL_SHA256:
        raise PatchError("Restore verification failed")
    print("[OK] Restored original exe:")
    print("     %s" % exe)
    print("     sha256=%s" % ORIGINAL_SHA256)
    print("[i] Backup kept at: %s" % backup)
    return 0


def cmd_patch(exe: Path, backup: Path, no_stop: bool) -> int:
    if not exe.is_file():
        raise PatchError("Exe not found: %s (use --exe PATH)" % exe)

    if not no_stop:
        stopped = stop_voicemeeter()
        if stopped:
            print("[i] Voicemeeter was closed automatically. Start it again after patching finishes.")
        wait_for_unlocked(exe)

    if backup.is_file():
        backup_data = backup.read_bytes()
        if sha256_bytes(backup_data) != ORIGINAL_SHA256:
            raise PatchError(
                "Backup .orig is not the supported original 3.1.2.2 build; nothing was overwritten."
            )
        plan = build_patch_plan(backup)
        exe_data = exe.read_bytes()
        if sha256_bytes(exe_data) == ORIGINAL_SHA256:
            print("[i] Patching original exe using the existing backup.")
        elif matches_patched_markers(exe_data, plan):
            print("[i] Exe is already patched; re-applying from backup.")
        else:
            raise PatchError(
                "Current exe is neither the original 3.1.2.2 nor output of this patcher "
                "(Voicemeeter may have been updated). Refusing to overwrite."
            )
        source = backup_data
    else:
        exe_data = exe.read_bytes()
        if sha256_bytes(exe_data) != ORIGINAL_SHA256:
            raise PatchError(
                "Unrecognized exe. This patcher only supports original Voicemeeter "
                "Potato 3.1.2.2 64-bit (sha256=%s)." % ORIGINAL_SHA256
            )
        shutil.copy2(exe, backup)
        print("[OK] Original backup created: %s" % backup)
        plan = build_patch_plan(backup)
        source = exe_data

    patched = apply_plan(source, plan)
    if exe.resolve() == DEFAULT_EXE.resolve():
        if sha256_bytes(patched) != PATCHED_SHA256:
            raise PatchError("Internal verification failed: patched hash mismatch")
    write_atomic(exe, patched)

    readback = exe.read_bytes()
    plan_after = build_patch_plan(backup)
    if not matches_patched_markers(readback, plan_after):
        raise PatchError("Readback verification failed")
    final_hash = sha256_bytes(readback)

    print("[OK] Patch applied successfully:")
    print("     exe   : %s" % exe)
    print("     sha256: %s" % final_hash)
    print("[i] Features: automatic evaluation popup disabled; UI label updates applied.")
    print("[i] Start Voicemeeter Potato normally (no launcher needed).")
    print_backup_note(backup)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Auto-patcher for Voicemeeter Potato 3.1.2.2 (64-bit) - "
                    "no evaluation popup + UI label updates."
    )
    parser.add_argument(
        "--exe",
        type=Path,
        default=DEFAULT_EXE,
        help="Path to voicemeeter8x64.exe (default: %s)" % DEFAULT_EXE,
    )
    parser.add_argument("--check", action="store_true", help="Show patch status without modifying files")
    parser.add_argument("--restore", action="store_true", help="Restore the exe from the .orig backup")
    parser.add_argument("--no-stop", action="store_true", help="Do not close Voicemeeter automatically")
    parser.add_argument("--no-elevate", action="store_true", help="Do not request UAC elevation automatically")
    parser.add_argument("--version", action="version", version="v-potato-patcher 1.0")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(raw_argv)
    if os.name != "nt":
        print("[ERROR] This patcher only supports Windows.", file=sys.stderr)
        return 1

    exe = args.exe
    backup = exe.with_name(exe.name + ".orig")

    try:
        if args.check:
            return cmd_check(exe, backup)

        if not args.no_elevate and not is_admin():
            relaunch_elevated(raw_argv)
            print("[i] Requesting Administrator privileges (UAC). "
                  "Patching runs in a new window.")
            return 0

        if args.restore:
            if not args.no_stop:
                stopped = stop_voicemeeter()
                if stopped:
                    print("[i] Voicemeeter was closed automatically.")
            return cmd_restore(exe, backup)

        return cmd_patch(exe, backup, args.no_stop)
    except PatchError as exc:
        print("[ERROR] %s" % exc, file=sys.stderr)
        return 1
    except Exception as exc:  # unexpected error
        print("[ERROR] %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
