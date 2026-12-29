#!/usr/bin/env python3
"""Patch the RPCS3 iOS v0.12 IPA and verify the rebuilt archive.

This script applies two arm64 binary patches to the official v0.12
armv8.4-a app.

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
"""

from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

BINARY_ENTRY = "Payload/RPCS3.app/RPCS3"
INFO_PLIST_ENTRY = "Payload/RPCS3.app/Info.plist"
CORE_DYLIB_ENTRY = "Payload/RPCS3.app/Frameworks/libRPCS3Core.dylib"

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


def patch_binary(path: Path) -> None:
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

    if changed:
        path.write_bytes(data)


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

    for patch in PATCHES:
        offset = patch["offset"]
        end = offset + len(patch["patched"])
        current = data[offset:end]
        if current != patch["patched"]:
            raise SystemExit(
                f"{patch['name']} patch not present at 0x{offset:x} "
                f"(found {current.hex()})"
            )
    print(
        f"Verified {ipa}: {len(names)} entries, picker and memory-gate patches "
        "present, no AppleDouble files."
    )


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
