#!/usr/bin/env python3
"""Check that a Mac binary has the right processor type and still runs on the oldest macOS we support.

The same file works in every az* product.
"""

from __future__ import annotations

from pathlib import Path
import struct
import sys

# Rust's defaults, and what every release so far has.
FLOORS = {"x86_64": (0x01000007, "10.12"), "aarch64": (0x0100000C, "11.0")}
MACHO_64 = 0xFEEDFACF
VERSION_MIN_MACOSX = 0x24
BUILD_VERSION = 0x32


def dotted(version: int) -> str:
    return f"{version >> 16}.{version >> 8 & 255}"


def read(binary: bytes) -> tuple[int, str]:
    """The processor type and the oldest macOS version it runs on."""
    magic, cpu, _, _, commands = struct.unpack_from("<5I", binary)
    if magic != MACHO_64:
        raise ValueError("not a 64-bit Mac binary for one processor type")
    offset = 32
    for _ in range(commands):
        command, size = struct.unpack_from("<2I", binary, offset)
        if command == VERSION_MIN_MACOSX:
            return cpu, dotted(struct.unpack_from("<I", binary, offset + 8)[0])
        if command == BUILD_VERSION:
            return cpu, dotted(struct.unpack_from("<I", binary, offset + 12)[0])
        offset += size
    raise ValueError("doesn't say which macOS it needs")


def check(target: str, binary: bytes) -> str:
    cpu, floor = FLOORS[target.split("-")[0]]
    found_cpu, found = read(binary)
    if found_cpu != cpu:
        raise ValueError(f"isn't built for {target}")
    if found != floor:
        raise ValueError(f"needs macOS {found}, but {target} releases run from {floor}")
    return floor


if __name__ == "__main__":
    try:
        print(f"{sys.argv[1]}: runs from macOS {check(sys.argv[1], Path(sys.argv[2]).read_bytes())}")
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f"{sys.argv[2]}: {error}")
