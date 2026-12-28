#!/usr/bin/env python3
"""Patch the RPCS3 iOS v0.12 firmware picker and clean the IPA for signing.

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

The repack step also removes macOS AppleDouble metadata (`._*`), `__MACOSX`,
`.DS_Store`, and stale `_CodeSignature` folders. Those AppleDouble files cause
signers to fail on entries such as `Frameworks/._libRPCS3Core.dylib`.
"""

from __future__ import annotations

import argparse
import hashlib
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


def should_strip(entry: str) -> bool:
    parts = entry.split("/")
    if any(part.startswith("._") for part in parts):
        return True
    if any(part == "_CodeSignature" for part in parts):
        return True
    if parts and parts[0] == "__MACOSX":
        return True
    if entry.endswith("/.DS_Store") or entry == ".DS_Store":
        return True
    return False


def patch_binary(data: bytes) -> tuple[bytes, bool]:
    if data[:4] != b"\xcf\xfa\xed\xfe":
        raise SystemExit("RPCS3 binary is not a little-endian 64-bit Mach-O")
    if len(data) < PATCH_END:
        raise SystemExit("RPCS3 binary is too small for the expected patch offset")

    current = data[PATCH_OFFSET:PATCH_END]
    if current == PATCHED_BYTES:
        return data, False
    if current != ORIGINAL_BYTES:
        raise SystemExit(
            "Unexpected bytes at 0x2ebb68; this is not the RPCS3 iOS v0.12 armv8.4-a binary.\n"
            f"Found: {current.hex()}"
        )
    patched = data[:PATCH_OFFSET] + PATCHED_BYTES + data[PATCH_END:]
    return patched, True


def patch_ipa(source: Path, destination: Path) -> None:
    if source.resolve() == destination.resolve():
        raise SystemExit("Source and destination IPA must be different files")

    changed = False
    found_binary = False
    found_info = False
    found_dylib = False
    stripped = 0

    with zipfile.ZipFile(source, "r") as zin:
        infos = zin.infolist()
        names = {info.filename for info in infos}
        for required in (BINARY_ENTRY, INFO_PLIST_ENTRY, CORE_DYLIB_ENTRY):
            if required not in names:
                raise SystemExit(f"Missing {required} in {source}")

        with zipfile.ZipFile(destination, "w", allowZip64=True) as zout:
            for info in infos:
                if should_strip(info.filename):
                    stripped += 1
                    continue
                payload = zin.read(info)
                if info.filename == BINARY_ENTRY:
                    found_binary = True
                    payload, changed = patch_binary(payload)
                elif info.filename == INFO_PLIST_ENTRY:
                    found_info = True
                elif info.filename == CORE_DYLIB_ENTRY:
                    found_dylib = True
                zout.writestr(info, payload, compress_type=info.compress_type)

    if not (found_binary and found_info and found_dylib):
        raise SystemExit("Failed to copy required app entries")

    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    state = "patched" if changed else "already patched"
    print(f"Wrote {destination} ({state}, stripped {stripped} signing-metadata entries)")
    print(f"Size: {destination.stat().st_size} bytes")
    print(f"SHA-256: {digest}")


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
        leftovers = [n for n in names if should_strip(n)]
        if leftovers:
            raise SystemExit(f"Unclean signing metadata remains: {leftovers[:10]}")
        data = z.read(BINARY_ENTRY)

    current = data[PATCH_OFFSET:PATCH_END]
    if current != PATCHED_BYTES:
        raise SystemExit(f"Patch not present at 0x2ebb68 (found {current.hex()})")
    print(f"Verified {ipa}: picker patch is present and IPA is clean for signing.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, help="official RPCS3 v0.12 IPA")
    parser.add_argument("destination", nargs="?", type=Path, help="patched output IPA")
    parser.add_argument("--verify", metavar="IPA", type=Path, help="verify an already-patched IPA")
    args = parser.parse_args()

    if args.verify is not None:
        verify_ipa(args.verify)
        return 0

    if args.source is None or args.destination is None:
        parser.error("source and destination are required unless --verify is used")
    patch_ipa(args.source, args.destination)
    verify_ipa(args.destination)
    return 0


if __name__ == "__main__":
    sys.exit(main())
