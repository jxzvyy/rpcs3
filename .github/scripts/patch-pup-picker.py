#!/usr/bin/env python3
"""Patch the RPCS3 iOS v0.12 firmware picker to accept regular data files.

The setup screen builds its allowed content types from `UTType.pup`, which is
`UTType(filenameExtension: "pup", conformingTo: .data) ?? .data`. On iOS this
resolves to a dynamic UTI, and the Files picker greys out PS3UPDAT.PUP files.

This replaces the lazy initializer for `UTType.pup` with a direct return of
`UTType.data`. The binary is a thin arm64 Mach-O, so virtual address
0x1002eba3c maps to file offset 0x2eba3c.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

BINARY_ENTRY = "Payload/RPCS3.app/RPCS3"
INFO_PLIST_ENTRY = "Payload/RPCS3.app/Info.plist"
PATCH_OFFSET = 0x2EBA3C

# arm64: adrp x1, page(0x100d8a178); add x1, x1, #0x178; adrp x4, ...; ldr x4, ...
ORIGINAL_BYTES = bytes.fromhex("e15400f021e00591e43d0090849c41f9")
# arm64: adrp x8, page(0x100d8a178); add x8, x8, #0x178; b UTType.data@stub; nop
PATCHED_BYTES = bytes.fromhex("e85400f008e10591176d15141f2003d5")
PATCH_END = PATCH_OFFSET + len(PATCHED_BYTES)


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
            "Unexpected bytes at 0x2eba3c; this is not the RPCS3 iOS v0.12 armv8.4-a binary.\n"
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

    with zipfile.ZipFile(source, "r") as zin:
        infos = zin.infolist()
        names = {info.filename for info in infos}
        if BINARY_ENTRY not in names:
            raise SystemExit(f"Missing {BINARY_ENTRY} in {source}")
        if INFO_PLIST_ENTRY not in names:
            raise SystemExit(f"Missing {INFO_PLIST_ENTRY} in {source}")

        with zipfile.ZipFile(destination, "w", allowZip64=True) as zout:
            for info in infos:
                payload = zin.read(info)
                if info.filename == BINARY_ENTRY:
                    found_binary = True
                    payload, changed = patch_binary(payload)
                elif info.filename == INFO_PLIST_ENTRY:
                    found_info = True
                zout.writestr(info, payload, compress_type=info.compress_type)

    if not (found_binary and found_info):
        raise SystemExit("Failed to copy required app entries")

    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    state = "patched" if changed else "already patched"
    print(f"Wrote {destination} ({state}, {destination.stat().st_size} bytes)")
    print(f"SHA-256: {digest}")


def verify_ipa(ipa: Path) -> None:
    with zipfile.ZipFile(ipa, "r") as z:
        bad = z.testzip()
        if bad is not None:
            raise SystemExit(f"Corrupt zip entry: {bad}")
        names = set(z.namelist())
        if INFO_PLIST_ENTRY not in names:
            raise SystemExit(f"Missing {INFO_PLIST_ENTRY}")
        data = z.read(BINARY_ENTRY)
    current = data[PATCH_OFFSET:PATCH_END]
    if current != PATCHED_BYTES:
        raise SystemExit(f"Patch not present at 0x2eba3c (found {current.hex()})")
    print(f"Verified {ipa}: PUP picker patch is present.")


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
