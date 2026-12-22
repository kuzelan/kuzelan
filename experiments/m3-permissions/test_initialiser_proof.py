"""Fail closed on unbound proof input, an incomplete verifier or wrong boot facts."""

from copy import deepcopy
import unittest

import initialiser_proof as proof
from initialiser_proof import COMBINED, FUNCTIONS, HOLE, bind_boot, check_report, render
from release_build import plan
from release_policy import decode_calls


class ProofTests(unittest.TestCase):
    def test_all_invocations_bound(self):
        calls = decode_calls(plan())
        original = render(HOLE, calls)
        self.assertEqual(original.count("Call {"), 31)
        for i in range(31):
            changed = calls.copy()
            f, op, k, a = calls[i]
            changed[i] = (f, op + 1, k, a)
            self.assertNotEqual(render(HOLE, changed), original)
        for invalid in (-1, 2**64, "0", True):
            with self.assertRaises(ValueError):
                render(HOLE, [(1, 2, [], [invalid])] + calls[1:])
        for template, data in (("", calls), (HOLE * 2, calls), (HOLE, calls[:-1])):
            with self.assertRaises(ValueError):
                render(template, data)

    def test_reviewed_handover_and_dispatch(self):
        source = render(proof.MODEL.read_text(), decode_calls(plan()))
        combined = source + proof.SCHEDULER.read_text()
        for clean, clause, names, pin in (
                (source, "!states[n].boot", FUNCTIONS, proof.PROOF),
                (combined, "history(image(), xs, es, n).calls == image()", COMBINED, proof.SCHEDULE)):
            weakened = clean.replace(clause, "true")
            self.assertNotEqual(clean, weakened)
            with self.subTest(clause=clause), self.assertRaisesRegex(ValueError, "unreviewed proof"):
                proof.verify({}, weakened, expected=names, pin=pin)

    def test_partial_proofs(self):
        summary = {"is-verifying-entire-crate": True, "encountered-vir-error": False,
                   "encountered-error": False, "success": True, "verified": 10, "errors": 0}
        rows = [dict(function=name, success=True) for name in sorted(FUNCTIONS)]
        report = {"verus": dict(version="v", profile="release"), "verification-results": summary,
                  "times-ms": {"smt": {"smt-run-module-times": [{"function-breakdown": rows}]}}}
        self.assertEqual(len(check_report(report, "v")), 10)
        self.assertEqual(len(COMBINED), 23)
        self.assertTrue({"init::history", "init::execution"} <= COMBINED)
        with self.assertRaises(ValueError):
            check_report(report, "v", expected=COMBINED)
        for key, value in summary.items():
            with self.assertRaises(ValueError):
                check_report({**report, "verification-results": {**summary, key: not value}}, "v")
        for name, success in (("other", True), (rows[1]["function"], True), (rows[0]["function"], False)):
            rows[0] = dict(function=name, success=success)
            with self.assertRaises(ValueError):
                check_report(report, "v")

    def test_boot_premises(self):
        root = dict(pc=0x400000, state=1, priority=255, max_priority=255, sc_period_ticks=0,
                    sc=123, budget_ticks=1, domain=0, affinity=0, ipc_buffer=0x405000)
        slots = {14: dict(pa=123)}
        pages = {}
        for i, slot in enumerate((19, 20, 21, 22, 23, 10, 9)):
            va = 0x400000 + 4096*i
            slots[slot] = dict(pa=va, va=va, asid=1)
            pages[va] = dict(rights=["read", "write"] + (["execute"] if i < 5 else []),
                             cached=True, pa=va)
        boot = dict(threads=dict(initialiser=root), cnodes={7: dict(slots=slots)}, boot_root=7,
                    spaces=dict(initialiser=dict(pages=pages)))
        bind_boot(boot)
        for name in root:
            changed = deepcopy(boot)
            changed["threads"]["initialiser"][name] ^= 1
            with self.assertRaises(ValueError):
                bind_boot(changed)
        for pa in (0x400000, 0x60250000):
            pages[0x405000]["pa"] = slots[10]["pa"] = pa
            with self.assertRaises(ValueError):
                bind_boot(boot)
