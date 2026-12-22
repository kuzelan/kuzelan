"""Offline controls for the M4.0 build gate."""

import struct
import unittest

import candidate
from probe_guest import load_region

from run import CACHE_ERROR, DISABLED, ENABLED, ORIGINAL, PATCHED, check_result


class GateTests(unittest.TestCase):
    def setUp(self):
        self.diagnostic = "".join(
            f"In function '{fn}':\n{CACHE_ERROR}\nSCTLR_NATIVE_USER_CACHE_OPS\n"
            for fn in ("armv_vcpu_boot_init", "vcpu_disable"))
        self.broken = {key: DISABLED[key] for key in ("gen_config.h", "gen_config.json")}
        self.broken["kernel_all_pp.c"] = "f9f60fecb14866c77992afc885f951c031f1831c68cd7c1ce4754f2a69d95bba"

    def test_packaged_kernel_and_zero_fill(self):
        mem = candidate.BOOT - 0x60000000
        va = 0xffc0000000
        prefix = bytearray(0xb090)
        struct.pack_into("<16Q", prefix, 0xb010, 0x5e14dead14de5ead, 128 + mem + 0x5000,
                         va, candidate.BOOT, candidate.BOOT + 0x5000, candidate.BOOT - 0x400000,
                         0x400000, 2, 0x60000000, mem, 0, 1, candidate.BOOT, 0x5000, mem, 1)
        elf = bytearray(256 + 0x20000)
        struct.pack_into("<Q", elf, 32, 64)
        struct.pack_into("<HH", elf, 54, 56, 2)
        struct.pack_into("<II6Q", elf, 64, 1, 7, 256, va, 0x60000000, 0x20000, mem, 8192)
        for pc, word in candidate.KERNEL.values():
            struct.pack_into("<I", elf, 256 + pc - va, word)
        loader = prefix + elf[256:].ljust(mem, b"\0") + bytes(0x5000)
        load_region(elf, loader)
        for offset, reason in ((0xb050, "directory"), (0xb090, "payload"), (-0x5001, "payload")):
            loader[offset] ^= 1
            with self.assertRaisesRegex(ValueError, reason):
                load_region(elf, loader)
            loader[offset] ^= 1
        elf[256 + 0x1085c] ^= 1
        loader[0xb090 + 0x1085c] ^= 1
        with self.assertRaisesRegex(ValueError, "instruction"):
            load_region(elf, loader)

    def test_four_cases(self):
        check_result("upstream", ORIGINAL, 0, "", ENABLED)
        check_result("patched", PATCHED, 0, "", ENABLED)
        check_result("broken", ORIGINAL, 1, self.diagnostic, self.broken)
        check_result("restricted", PATCHED, 0, "", DISABLED)

    def test_wrong_rejection(self):
        for code, log in [(0, self.diagnostic), (125, self.diagnostic), (1, "timeout"),
                          (1, self.diagnostic.replace("vcpu_disable", "unknown")),
                          (1, self.diagnostic + "fatal error: missing input\n")]:
            with self.subTest(code=code, log=log), self.assertRaises(ValueError):
                check_result("broken", ORIGINAL, code, log, self.broken)
        with self.assertRaises(ValueError):
            check_result("broken", ORIGINAL, 1, self.diagnostic, DISABLED)

    def test_wrong_artifact_or_patch(self):
        with self.assertRaises(ValueError):
            check_result("restricted", ORIGINAL, 0, "", DISABLED)
        with self.assertRaises(ValueError):
            check_result("restricted", PATCHED, 0, "", ENABLED)
        for name in DISABLED:
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_result("restricted", PATCHED, 0, "", {**DISABLED, name: "different"})
        with self.assertRaises(ValueError):
            check_result("patched", PATCHED, 0, "", {**ENABLED, "kernel.elf": "different"})


if __name__ == "__main__":
    unittest.main()
