"""Keep both setup profiles isolated even though their A64 interpreter is shared."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import guest_abi
import guest_image
import proof_driver
import setup_machine
import single_build
import single_policy
import single_proof
from setup_fixture import CODE, change


class SingleTests(unittest.TestCase):
    def test_direct_build(self):
        # No SDK executable needed. Check the compiler inputs and final plan
        # before the live gate repeats the build against the pinned SDK.
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            lib = work / "sdk/board/virt/release/lib"
            lib.mkdir(parents=True)
            (lib / "microkit.ld").write_text("ENTRY(_start) 0x200000 *(.text.start)")
            m2 = dict(SDK="sdk", BOARD="virt", TARGET="aarch64",
                      run=lambda *args, cwd: calls.append(args))
            with patch.object(guest_image, "assemble") as assemble:
                single_build.build(m2, work)
                assemble.assert_called_once_with(m2, work, 0x400000, single_build.plan())
            self.assertEqual([args[-1] for args in calls], ["setup.elf", "landing.o", "task.elf"])
            self.assertIn("link-arg=-Tsingle.ld", calls[-1])
            self.assertIn("link-arg=landing.o", calls[-1])
            self.assertFalse((work / "loader.img").exists())

    def test_reject_bad_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with self.assertRaisesRegex(ValueError, "one invocation page"):
                guest_image.assemble({}, work, 0x400000, bytes(4095))
            with self.assertRaisesRegex(ValueError, "release plan size"):
                guest_abi.decode_calls(bytes([47]) + bytes(4095), expected=47)
            with self.assertRaisesRegex(ValueError, "unsupported single-thread image"):
                single_policy.decode_image(bytes(5 * 4096))

    def test_separate_profiles(self):
        data = single_build.plan()
        self.assertEqual(setup_machine.prove_single(CODE, data)["error_stops"], 24)
        with self.assertRaises(ValueError):
            setup_machine.prove(CODE, data)
        with self.assertRaises(ValueError):
            setup_machine.prove_single(CODE, bytes(4096))
        with self.assertRaises(ValueError):
            guest_abi.decode_calls(data, expected=31)

    def test_setup_error_branch(self):
        with self.assertRaises(ValueError):
            setup_machine.prove_single(change(0xc4, 0xd503201f), single_build.plan())

    def test_reviewed_handover(self):
        calls = guest_abi.decode_calls(single_build.plan(), expected=24)
        source = proof_driver.render(single_proof.MODEL.read_text(), calls, count=24)
        weakened = source.replace("n >= 70 && history(events, n, r).calls == image()", "true")
        self.assertNotEqual(source, weakened)
        with self.assertRaisesRegex(ValueError, "unreviewed proof"):
            proof_driver.verify({}, weakened, expected=single_proof.FUNCTIONS, pin=single_proof.PROOF)

    def test_reject_partial_report(self):
        names = single_proof.FUNCTIONS
        self.assertEqual(len(names), 12)
        self.assertTrue({"init::history", "init::execution"} <= names)
        rows = [dict(function=name, success=True) for name in sorted(names)]
        result = {"is-verifying-entire-crate": True, "encountered-vir-error": False,
                  "encountered-error": False, "success": True, "verified": 12, "errors": 0}
        report = {"verus": dict(version="v", profile="release"), "verification-results": result,
                  "times-ms": {"smt": {"smt-run-module-times": [{"function-breakdown": rows}]}}}
        self.assertEqual(set(proof_driver.check_report(report, "v", expected=names)), names)
        for field in result:
            with self.subTest(field=field), self.assertRaises(ValueError):
                changed = {**report, "verification-results": {**result, field: not result[field]}}
                proof_driver.check_report(changed, "v", expected=names)
        # A matching total cannot substitute for the exact v3 proof functions.
        rows[0] = dict(function="init::retirement", success=True)
        with self.assertRaisesRegex(ValueError, "unexpected proof functions"):
            proof_driver.check_report(report, "v", expected=names)

    def test_proof_input(self):
        calls = guest_abi.decode_calls(single_build.plan(), expected=24)
        model = single_proof.MODEL.read_text()
        for invalid in (calls[:-1], calls + calls[:1], calls[:-1] + [(1, 5, [2**64], [])]):
            with self.assertRaises(ValueError):
                proof_driver.render(model, invalid, count=24)
