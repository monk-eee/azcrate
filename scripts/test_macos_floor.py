from __future__ import annotations

import struct
import unittest

import macos_floor

INTEL, ARM = "x86_64-apple-darwin", "aarch64-apple-darwin"


def binary(cpu: int, *commands: bytes) -> bytes:
    return struct.pack("<8I", macos_floor.MACHO_64, cpu, 3, 2, len(commands), 0, 0, 0) + b"".join(commands)


def old_style(major: int, minor: int) -> bytes:
    return struct.pack("<4I", macos_floor.VERSION_MIN_MACOSX, 16, major << 16 | minor << 8, 15 << 16)


def new_style(major: int, minor: int) -> bytes:
    return struct.pack("<6I", macos_floor.BUILD_VERSION, 24, 1, major << 16 | minor << 8, 15 << 16, 0)


class MacosFloorTest(unittest.TestCase):
    def test_accepts_both_ways_of_stating_the_version(self) -> None:
        other = struct.pack("<4I", 0x1B, 16, 7, 7)
        self.assertEqual(macos_floor.check(INTEL, binary(0x01000007, other, old_style(10, 12))), "10.12")
        self.assertEqual(macos_floor.check(INTEL, binary(0x01000007, other, new_style(10, 12))), "10.12")
        self.assertEqual(macos_floor.check(ARM, binary(0x0100000C, other, new_style(11, 0))), "11.0")

    def test_refuses_a_newer_macos_the_wrong_processor_and_other_files(self) -> None:
        for target, data, message in (
            (INTEL, binary(0x01000007, old_style(10, 13)), "needs macOS 10.13"),
            (ARM, binary(0x0100000C, new_style(15, 0)), "needs macOS 15.0"),
            (INTEL, binary(0x0100000C, new_style(11, 0)), "isn't built for"),
            (ARM, binary(0x0100000C), "doesn't say"),
            (ARM, b"\x7fELF" + bytes(40), "not a 64-bit Mac binary"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                macos_floor.check(target, data)


if __name__ == "__main__":
    unittest.main()
