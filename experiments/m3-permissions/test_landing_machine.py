"""Offline checks for the return guard and register scrub. No guest required."""

import struct
import unittest

from landing_machine import prove

# From the pinned rustc object disassembly. The actual gate reads the new
# executable frame from the fresh image independently of this fixture.
WORDS = (
    0xb50004e1, 0xd29c0009, 0xf2bfffe9, 0xf2c01fe9, 0x9100013f,
    0xd51bd05f, 0xd51b421f, *range(0xaa1f03e0, 0xaa1f03ff),
    0x1400002a, 0xd5033fdf, 0x17ffffff,
)
PAGE = (bytes(0xc0) + struct.pack("<41I", *WORDS)).ljust(4096, b"\0")


class LandingTests(unittest.TestCase):
    def test_success_and_closed_error_path(self):
        self.assertEqual(prove(PAGE), dict(entry=0x4000c0, target=0x400200, sp=0xffffffe000,
                                          cleared_gprs=31, tpidr_el0=0, nzcv=0,
                                          success_steps=39, error_stop=0x40015c))
        for bad in (PAGE[:-1], PAGE + b"x", bytearray(PAGE)):
            with self.assertRaises(ValueError):
                prove(bad)

    def test_guard_and_branch_targets(self):
        for offset, word, reason in (
            (0xc0, 0x350004e1, "reply guard"),  # W1 misses high error bits
            (0xc0, 0xb5000a01, "error stop"),   # errors branch to runtime
            (0xcc, 0xf2c00009, "stack"),        # omit high stack address bits
            (0xd4, 0xd51bd049, "TPIDR_EL0"),    # copy x9 to TLS
            (0xd8, 0xd503201f, "NZCV"),         # keep flags
            (0x154, 0xaa1f03fd, "register"),    # leave link register live
            (0x158, 0x9400002a, "runtime"),     # BL repopulates x30
            (0x160, 0x14000028, "error stop"),  # stop escapes
        ):
            with self.subTest(offset=offset, word=word), self.assertRaisesRegex(ValueError, reason):
                prove(PAGE[:offset] + struct.pack("<I", word) + PAGE[offset + 4:])

    def test_all_single_bit_changes(self):
        for bit in range(0x200 * 8):
            changed = bytearray(PAGE)
            changed[bit // 8] ^= 1 << (bit % 8)
            with self.assertRaises(ValueError, msg=f"bit {bit}"):
                prove(bytes(changed))
