"""Offline controls for the M4.0 build gate."""

import unittest

from run import CACHE_ERROR, DISABLED, ENABLED, ORIGINAL, PATCHED, check_result


class GateTests(unittest.TestCase):
    def setUp(self):
        self.diagnostic = "".join(
            f"In function '{fn}':\n{CACHE_ERROR}\nSCTLR_NATIVE_USER_CACHE_OPS\n"
            for fn in ("armv_vcpu_boot_init", "vcpu_disable"))
        self.broken = {key: DISABLED[key] for key in ("gen_config.h", "gen_config.json")}
        self.broken["kernel_all_pp.c"] = "f9f60fecb14866c77992afc885f951c031f1831c68cd7c1ce4754f2a69d95bba"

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
