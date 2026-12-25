# SPDX-FileCopyrightText: 2026 Kuzelan contributors
# SPDX-License-Identifier: BSD-2-Clause
"""Fail-closed tests for the three-event VSpace branch observation."""

import importlib.util
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("m53_vspace_run", HERE / "run.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def row(pc, regs):
    return "event,0," + format(pc, "x") + "," + ",".join(format(v, "x") for v in regs)


class VSpaceEvents(unittest.TestCase):
    own_frame = 0x60286000

    def check_rows(self, rows, case="own_page"):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "trace.log"
            log.write_text("\n".join(rows) + "\n")
            return runner.parse_events(log, 0, "A", case, self.own_frame)

    def good(self, case):
        label, start, end, branch, response = runner.CASES[case]
        tag = (label << 12) | (0 if case == "map_on_root" else 2)
        if case == "own_page":
            at_branch = (39, (1 << 39) + self.own_frame,
                         (1 << 39) + self.own_frame + 7, self.own_frame, 3)
        elif case == "store_unmapped":
            at_branch = (0, 30, 0, 130, 3)
        else:
            at_branch = (5, 0, 3, 0, 3)
        return [row(runner.DONE["A"], (3, tag, start, end, runner.MAX_WORD)),
                row(branch, at_branch)]

    def test_all_three_expected_paths(self):
        for case in runner.CASES:
            with self.subTest(case=case):
                self.assertEqual(len(self.check_rows(self.good(case), case)), 2)

    def test_missing_or_extra_branch_rejected(self):
        rows = self.good("own_page")
        for changed in (rows[:1], rows + rows[1:2],
                        [rows[1], rows[0]]):
            with self.assertRaises(runner.m53.Mismatch):
                self.check_rows(changed)

    def test_wrong_target_and_branch_rejected(self):
        rows = self.good("store_unmapped")
        bad_issue = list(rows)
        bad_issue[0] = row(runner.DONE["A"],
                           (3, 0x27002, 0x201000, 0x201008, runner.MAX_WORD))
        bad_branch = list(rows)
        bad_branch[1] = row(runner.CASES["store_unmapped"][3],
                            (1, 30, 0, 130, 3))
        for changed in (bad_issue, bad_branch):
            with self.assertRaises(runner.m53.Mismatch):
                self.check_rows(changed, "store_unmapped")


if __name__ == "__main__":
    unittest.main()
