#!/usr/bin/env python3
"""Patch the RPCS3 iOS v0.12 IPA and verify the rebuilt archive.

This script applies two arm64 binary patches to the official v0.12
armv8.4-a app, and embeds the FileImportFix library for the document picker.

1. Firmware picker (file offset 0x2ebb68)
   The setup screen builds its allowed content types from `UTType.pup`, which is
   `UTType(filenameExtension: "pup", conformingTo: .data) ?? .data`. On iOS the
   extension lookup resolves to a dynamic UTI, and PS3UPDAT.PUP is greyed out in
   the document picker.

   All of the app's `UTType` extension properties share one lazy-initializer
   helper at 0x1002eba7c. At 0x1002ebb68 it branches to copy the dynamic UTI when
   the optional result is non-nil, and otherwise falls through to copy the static
   fallback stored in x20. For `.pup`, that fallback is `UTType.data`. Replacing
   the conditional branch with a NOP always writes the fallback, using the
   original allocation/projection logic so the value lands in the real static
   storage buffer.

2. Startup memory gate (file offset 0x2eec6c)
   The Swift helper `checkAppEntitlement(_:)` at 0x1002eec6c asks iOS for the
   signed entitlements `com.apple.developer.kernel.increased-memory-limit` and
   `com.apple.developer.kernel.extended-virtual-addressing`. `CoreController`
   stores the two results in `hasIncreasedMemoryLimitEntitlement` and
   `hasExtendedVirtualAddressingEntitlement`. The launch screen and the core
   start/load/initialize functions stop when the memory-limit result is false.

   Replacing the function prologue with `mov w0, #1; ret` makes the helper
   always return true, so both checks pass on profiles that do not allow the
   restricted entitlements. iOS still enforces the real memory limit, so large
   games can be closed when memory runs low.

3. Document picker copy mode (embedded FileImportFix.dylib)
   SwiftUI's `fileImporter` asks `UIDocumentPickerViewController` for an
   "open in place" picker. On apps re-signed with a personal certificate
   (Feather, ESign and similar), tapping a file in that mode does nothing.
   FileImportFix (MIT, https://github.com/huami1314/FileImportFix) hooks the
   picker initializer and forces `asCopy: YES`. The picker then copies the
   selected file and returns it to the app. RPCS3 already copies the PUP into
   its own sandbox, so the result is the same.

   The arm64 slice of FileImportFix.dylib is placed in
   `Payload/RPCS3.app/Frameworks/`, and an `LC_LOAD_DYLIB` command for
   `@executable_path/Frameworks/FileImportFix.dylib` is added to the main
   binary. The header has unused padding before `__text`, so the command fits
   without moving any other data.
"""

from __future__ import annotations

import argparse
import struct
import sys
import zipfile
from pathlib import Path

BINARY_ENTRY = "Payload/RPCS3.app/RPCS3"
INFO_PLIST_ENTRY = "Payload/RPCS3.app/Info.plist"
CORE_DYLIB_ENTRY = "Payload/RPCS3.app/Frameworks/libRPCS3Core.dylib"
PICKER_FIX_ENTRY = "Payload/RPCS3.app/Frameworks/FileImportFix.dylib"
PICKER_FIX_PATH = "@executable_path/Frameworks/FileImportFix.dylib"
PICKER_FIX_LOCAL_NAME = "FileImportFix.dylib"

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64_ALL = 0
MH_DYLIB = 6
LC_LOAD_DYLIB = 0xC
LC_SEGMENT_64 = 0x19
LC_ID_DYLIB = 0xD

# 1. arm64 helper 0x1002eba7c, branch just after checking optional UTType at x21:
#   0x1002ebb64: cmp  w0, #1
#   0x1002ebb68: b.ne 0x1002ebb98   ; copy dynamic UTType if non-nil
#   0x1002ebb6c: mov  x8, x24       ; otherwise store x20 fallback (UTType.data)
#
# 2. arm64 function 0x1002eec6c `checkAppEntitlement(_:) -> Bool`:
#   0x1002eec6c: sub  sp, sp, #0x40
#   0x1002eec70: stp  x22, x21, [sp, #0x10]
#   Replaced by:
#   0x1002eec6c: mov  w0, #1
#   0x1002eec70: ret
PATCHES = (
    {
        "name": "picker fallback",
        "offset": 0x2EBB68,
        "original": bytes.fromhex("81010054"),
        "patched": bytes.fromhex("1f2003d5"),  # nop
    },
    {
        "name": "startup memory gate",
        "offset": 0x2EEC6C,
        "original": bytes.fromhex("ff0301d1f65701a9"),
        "patched": bytes.fromhex("20008052c0035fd6"),  # mov w0, #1 ; ret
    },
)


def is_appledouble(entry: str) -> bool:
    parts = entry.split("/")
    if any(part.startswith("._") for part in parts):
        return True
    if parts and parts[0] == "__MACOSX":
        return True
    if entry.endswith("/.DS_Store") or entry == ".DS_Store":
        return True
    return False


def load_commands(data: bytes | bytearray):
    """Yield (offset, cmd, cmdsize) for each 64-bit Mach-O load command."""
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        raise SystemExit("Not a little-endian 64-bit Mach-O file")
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    if 32 + sizeofcmds > len(data):
        raise SystemExit("Load commands extend past the end of the file")
    off = 32
    for _ in range(ncmds):
        if off + 8 > 32 + sizeofcmds:
            raise SystemExit("Truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > 32 + sizeofcmds:
            raise SystemExit(f"Invalid load command size {cmdsize} at 0x{off:x}")
        yield off, cmd, cmdsize
        off += cmdsize


def find_load_dylib(data: bytes | bytearray, path: str) -> int | None:
    for off, cmd, cmdsize in load_commands(data):
        if cmd != LC_LOAD_DYLIB:
            continue
        if cmdsize <= 24:
            continue
        name = bytes(data[off + 24 : off + cmdsize]).split(b"\0", 1)[0]
        if name == path.encode():
            return off
    return None


def first_section_file_offset(data: bytes | bytearray) -> int:
    """Lowest file offset of a real section in the __TEXT segment."""
    limit = None
    for off, cmd, cmdsize in load_commands(data):
        if cmd != LC_SEGMENT_64:
            continue
        fileoff = struct.unpack_from("<Q", data, off + 40)[0]
        if fileoff != 0:
            continue
        nsects = struct.unpack_from("<I", data, off + 64)[0]
        so = off + 72
        for _ in range(nsects):
            size = struct.unpack_from("<Q", data, so + 40)[0]
            section_off = struct.unpack_from("<I", data, so + 48)[0]
            flags = struct.unpack_from("<I", data, so + 64)[0]
            is_zerofill = (flags & 0xFF) in (0x1, 0xC, 0x12)
            if size > 0 and not is_zerofill and section_off > 0:
                if limit is None or section_off < limit:
                    limit = section_off
            so += 80
    if limit is None:
        raise SystemExit("Could not find the start of the __TEXT sections")
    return limit


def add_load_dylib(data: bytearray, path: str) -> bool:
    if find_load_dylib(data, path) is not None:
        print(f"LC_LOAD_DYLIB {path} is already present")
        return False

    raw = path.encode() + b"\0"
    pad = (-len(raw)) % 8
    cmdsize = 24 + len(raw) + pad
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    end = 32 + sizeofcmds
    limit = first_section_file_offset(data)
    if end + cmdsize > limit:
        raise SystemExit(
            f"No room for LC_LOAD_DYLIB: header ends at 0x{end:x}, "
            f"first section starts at 0x{limit:x}, need {cmdsize} bytes"
        )
    command = struct.pack(
        "<IIIIII",
        LC_LOAD_DYLIB,
        cmdsize,
        24,  # name offset from the start of the load command
        2,  # timestamp
        0x10000,  # current_version 1.0.0
        0x10000,  # compatibility_version 1.0.0
    ) + raw + b"\0" * pad
    data[end : end + cmdsize] = command
    struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + cmdsize)
    print(f"Added LC_LOAD_DYLIB {path} at 0x{end:x} ({cmdsize} bytes)")
    return True


def validate_thin_dylib(data: bytes, source: str) -> None:
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        raise SystemExit(f"{source}: arm64 slice is not a 64-bit Mach-O")
    cputype, cpusubtype, filetype = struct.unpack_from("<iiI", data, 4)
    if cputype != CPU_TYPE_ARM64:
        raise SystemExit(f"{source}: unexpected CPU type 0x{cputype & 0xFFFFFFFF:x}")
    if filetype != MH_DYLIB:
        raise SystemExit(f"{source}: not a dylib (filetype {filetype})")
    if (cpusubtype & 0x00FFFFFF) != CPU_SUBTYPE_ARM64_ALL:
        raise SystemExit(
            f"{source}: arm64 slice has subtype 0x{cpusubtype & 0xFFFFFFFF:x}, "
            "expected plain arm64"
        )


def load_arm64_dylib(path: Path) -> bytes:
    """Return a thin arm64 dylib, extracting it from a fat file if needed."""
    raw = path.read_bytes()
    if len(raw) < 8:
        raise SystemExit(f"{path}: file is too small")
    first_be = struct.unpack_from(">I", raw, 0)[0]
    if first_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        chosen = None
        for i in range(nfat):
            cputype, cpusubtype, offset, size, _align = struct.unpack_from(
                ">iiIII", raw, 8 + i * 20
            )
            if (
                cputype == CPU_TYPE_ARM64
                and (cpusubtype & 0x00FFFFFF) == CPU_SUBTYPE_ARM64_ALL
            ):
                chosen = (offset, size)
                break
        if chosen is None:
            raise SystemExit(f"{path}: no plain arm64 slice found")
        offset, size = chosen
        if offset + size > len(raw):
            raise SystemExit(f"{path}: fat slice extends past the end of the file")
        data = raw[offset : offset + size]
    else:
        data = raw
    validate_thin_dylib(data, str(path))
    return data


def patch_binary(path: Path, picker_fix: Path | None = None) -> None:
    data = bytearray(path.read_bytes())
    if data[:4] != b"\xcf\xfa\xed\xfe":
        raise SystemExit(f"{path} is not a little-endian 64-bit Mach-O")

    changed = False
    for patch in PATCHES:
        offset = patch["offset"]
        end = offset + len(patch["patched"])
        if len(data) < end:
            raise SystemExit(f"{path} is too small for {patch['name']} at 0x{offset:x}")

        current = bytes(data[offset:end])
        if current == patch["patched"]:
            print(f"{path}: {patch['name']} patch is already present")
            continue
        if current != patch["original"]:
            raise SystemExit(
                f"Unexpected bytes at 0x{offset:x} for {patch['name']}; "
                "this is not the RPCS3 iOS v0.12 armv8.4-a binary.\n"
                f"Found: {current.hex()}"
            )
        data[offset:end] = patch["patched"]
        changed = True
        print(f"{path}: patched {patch['name']} at 0x{offset:x}")

    if picker_fix is not None:
        dylib = load_arm64_dylib(picker_fix)
        dest = path.parent / "Frameworks" / PICKER_FIX_LOCAL_NAME
        if not dest.parent.is_dir():
            raise SystemExit(f"Missing Frameworks directory next to {path}")
        dest.write_bytes(dylib)
        print(f"Embedded {dest} ({len(dylib)} bytes, arm64 dylib)")
        if add_load_dylib(data, PICKER_FIX_PATH):
            changed = True

    if changed:
        path.write_bytes(data)


def verify_ipa(ipa: Path) -> None:
    with zipfile.ZipFile(ipa, "r") as z:
        bad = z.testzip()
        if bad is not None:
            raise SystemExit(f"Corrupt zip entry: {bad}")
        names = z.namelist()
        name_set = set(names)
        for required in (
            BINARY_ENTRY,
            INFO_PLIST_ENTRY,
            CORE_DYLIB_ENTRY,
            PICKER_FIX_ENTRY,
        ):
            if required not in name_set:
                raise SystemExit(f"Missing {required}")
        leftovers = [n for n in names if is_appledouble(n)]
        if leftovers:
            raise SystemExit(f"AppleDouble metadata remains: {leftovers[:10]}")
        data = z.read(BINARY_ENTRY)
        picker_fix = z.read(PICKER_FIX_ENTRY)

    for patch in PATCHES:
        offset = patch["offset"]
        end = offset + len(patch["patched"])
        current = data[offset:end]
        if current != patch["patched"]:
            raise SystemExit(
                f"{patch['name']} patch not present at 0x{offset:x} "
                f"(found {current.hex()})"
            )
    load_off = find_load_dylib(data, PICKER_FIX_PATH)
    if load_off is None:
        raise SystemExit(f"LC_LOAD_DYLIB {PICKER_FIX_PATH} is missing")
    validate_thin_dylib(picker_fix, PICKER_FIX_ENTRY)
    if b"initForOpeningContentTypes:asCopy:" not in picker_fix:
        raise SystemExit("FileImportFix.dylib does not hook the document picker")
    print(
        f"Verified {ipa}: {len(names)} entries, picker and memory-gate patches "
        "present, FileImportFix.dylib embedded and loaded, no AppleDouble files."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--patch-binary",
        metavar="BINARY",
        type=Path,
        help="patch an extracted RPCS3 Mach-O",
    )
    parser.add_argument(
        "--picker-fix",
        metavar="DYLIB",
        type=Path,
        help="FileImportFix dylib (fat or arm64) to embed with --patch-binary",
    )
    parser.add_argument("--verify-ipa", metavar="IPA", type=Path, help="verify a rebuilt IPA")
    args = parser.parse_args()

    if args.patch_binary is not None:
        patch_binary(args.patch_binary, args.picker_fix)
        return 0
    if args.verify_ipa is not None:
        if args.picker_fix is not None:
            parser.error("--picker-fix is only valid with --patch-binary")
        verify_ipa(args.verify_ipa)
        return 0

    parser.error("use --patch-binary or --verify-ipa")
    return 2


if __name__ == "__main__":
    sys.exit(main())
