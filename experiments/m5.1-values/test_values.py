"""Deterministic source-transform and store-layout checks for M5.1 value controls."""

from hashlib import sha256
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parent
RUN = runpy.run_path(str(HERE / "run.py"))
OBSERVE = runpy.run_path(str(HERE / "observe.py"))
NEW_INCLUDE = 'include!(concat!(env!("KUZELAN_M1_CORE_DIR"), "/core.rs"));'
STORE_HASHES = {
    "zero": "c76b904d65ed68783e9525d16976ed89e4b543a8cdcb93eb9b585438237663d4",
    "max": "58d5ab5aab858a8bb2819a5b30c6ce98684e5875a63fd4fc58569a983e18712b",
}


class ValueControls(unittest.TestCase):
    def test_exact_original_inputs(self):
        self.assertEqual(RUN["sha"](RUN["M51"] / "service.rs"),
                         RUN["ORIGINAL_SERVICE_SHA"])
        self.assertEqual(RUN["sha"](HERE.parent / "m1-verified-read/src/core.rs"),
                         "f76ef68f0e8fb3cbaad567984f0360365c994fb8db8ce1a94e9df523b260ac7b")

    def test_single_store_cell_transform(self):
        original = (RUN["M51"] / "service.rs").read_text()
        for case, value in RUN["VALUES"].items():
            variant = RUN["variant_source"](value)
            replacement = f"[[Some(11), Some(111), Some({value})], [Some(22), Some(222), None]]"
            self.assertEqual(variant.count(replacement), 1, case)
            self.assertEqual(variant.count(NEW_INCLUDE), 1, case)
            self.assertEqual(variant.replace(replacement, RUN["ORIGINAL_ROWS"])
                                      .replace(NEW_INCLUDE, RUN["ORIGINAL_INCLUDE"]), original)
            self.assertEqual(sha256(variant.encode()).hexdigest(), RUN["PINS"][case][0])

    def test_present_value_encoding(self):
        for case, value in RUN["VALUES"].items():
            data = OBSERVE["expected_store"](value)
            self.assertEqual(len(data), 48)
            self.assertEqual(data[16:24], bytes((1, 0, 0, 0)) + value.to_bytes(4, "little"))
            self.assertEqual(sha256(data).hexdigest(), STORE_HASHES[case])
        self.assertNotEqual(OBSERVE["expected_store"](0),
                            OBSERVE["expected_store"](0xffff_ffff))

    def test_other_values_rejected(self):
        with self.assertRaises(RUN["Mismatch"]):
            RUN["variant_source"](1)


if __name__ == "__main__":
    unittest.main()
