#!/usr/bin/env python3
"""Patch the RPCS3 iOS v0.12 firmware picker and verify the rebuilt IPA.

The setup screen builds its allowed content types from `UTType.pup`, which is
`UTType(filenameExtension: "pup", conformingTo: .data) ?? .data`. On iOS the
extension lookup resolves to a dynamic UTI, and PS3UPDAT.PUP is greyed out in
the document picker.

All of the app's `UTType` extension properties share one lazy-initializer
helper at 0x1002eba7c. At 0x1002ebb68 it branches to copy the dynamic UTI when
the optional result is non-nil, and otherwise falls through to copy the static
fallback stored in x20. For `.pup`, that fallback is `UTType.data`. Replacing
the conditional branch at file offset 0x2ebb68 with a NOP always writes the
fallback, using the original allocation/projection logic so the value lands in
the real static storage buffer.
"""

from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

BINARY_ENTRY = "Payload/RPCS3.app/RPCS3"
INFO_PLIST_ENTRY = "Payload/RPCS3.app/Info.plist"
CORE_DYLIB_ENTRY = "Payload/RPCS3.app/Frameworks/libRPCS3Core.dylib"

# arm64 helper 0x1002eba7c, branch just after checking optional UTType at x21:
#   0x1002ebb64: cmp  w0, #1
#   0x1002ebb68: b.ne 0x1002ebb98   ; copy dynamic UTType if non-nil
#   0x1002ebb6c: mov  x8, x24       ; otherwise store x20 fallback (UTType.data)
PATCH_OFFSET = 0x2EBB68
ORIGINAL_BYTES = bytes.fromhex("81010054")
PATCHED_BYTES = bytes.fromhex("1f2003d5")  # nop
PATCH_END = PATCH_OFFSET + len(PATCHED_BYTES)


def is_appledouble(entry: str) -> bool:
    parts = entry.split("/")
    if any(part.startswith("._") for part in parts):
        return True
    if parts and parts[0] == "__MACOSX":
        return True
    if entry.endswith("/.DS_Store") or entry == ".DS_Store":
        return True
    return False


def patch_binary(path: Path) -> None:
    data = bytearray(path.read_bytes())
    if data[:4] != b"\xcf\xfa\xed\xfe":
        raise SystemExit(f"{path} is not a little-endian 64-bit Mach-O")
    if len(data) < PATCH_END:
        raise SystemExit(f"{path} is too small for the expected patch offset")

    current = bytes(data[PATCH_OFFSET:PATCH_END])
    if current == PATCHED_BYTES:
        print(f"{path}: picker patch is already present")
        return
    if current != ORIGINAL_BYTES:
        raise SystemExit(
            "Unexpected bytes at 0x2ebb68; this is not the RPCS3 iOS v0.12 armv8.4-a binary.\n"
            f"Found: {current.hex()}"
        )
    data[PATCH_OFFSET:PATCH_END] = PATCHED_BYTES
    path.write_bytes(data)
    print(f"{path}: patched picker fallback at 0x2ebb68")


def verify_ipa(ipa: Path) -> None:
    with zipfile.ZipFile(ipa, "r") as z:
        bad = z.testzip()
        if bad is not None:
            raise SystemExit(f"Corrupt zip entry: {bad}")
        names = z.namelist()
        name_set = set(names)
        for required in (BINARY_ENTRY, INFO_PLIST_ENTRY, CORE_DYLIB_ENTRY):
            if required not in name_set:
                raise SystemExit(f"Missing {required}")
        leftovers = [n for n in names if is_appledouble(n)]
        if leftovers:
            raise SystemExit(f"AppleDouble metadata remains: {leftovers[:10]}")
        data = z.read(BINARY_ENTRY)

    current = data[PATCH_OFFSET:PATCH_END]
    if current != PATCHED_BYTES:
        raise SystemExit(f"Patch not present at 0x2ebb68 (found {current.hex()})")
    print(f"Verified {ipa}: {len(names)} entries, picker patch present, no AppleDouble files.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--patch-binary", metavar="BINARY", type=Path, help="patch an extracted RPCS3 Mach-O")
    parser.add_argument("--verify-ipa", metavar="IPA", type=Path, help="verify a rebuilt IPA")
    args = parser.parse_args()

    if args.patch_binary is not None:
        patch_binary(args.patch_binary)
        return 0
    if args.verify_ipa is not None:
        verify_ipa(args.verify_ipa)
        return 0

    parser.error("use --patch-binary or --verify-ipa")
    return 2


if __name__ == "__main__":
    sys.exit(main())
