"""Offline cases for the service edits and the expected results. No image is booted."""

import struct
import unittest

from fixtures import EDITS, UNSET, check_run, edit
from policy import Mismatch

REQUEST, REPLY = 0x4b5001, 0x4b6002


def elf(words):
    """Return zeros with the given instruction words at their service addresses."""
    data = bytearray(0x10100)
    for address, word in words.items():
        struct.pack_into("<I", data, address - 0x200000 + 0x10000, word)
    return bytes(data)


class Edit(unittest.TestCase):
    def test_changes_one_word(self):
        before = elf({0x20001c: 0xf2c00de8, 0x200020: 0x5280016b, 0x200024: 0xb9000d5f})
        self.assertEqual(edit(before, EDITS["a0_zero"]),
                         elf({0x20001c: 0xf2c00de8, 0x200020: 0x5280000b, 0x200024: 0xb9000d5f}))
        self.assertEqual(edit(before, None), before)

    def test_refuses_another_old_word(self):
        with self.assertRaisesRegex(Mismatch, "holds 0x5280018b at 0x200020"):
            edit(elf({0x200020: 0x5280018b}), EDITS["a0_zero"])


def run(answers, results, store):
    """Return a queue run in the form history() gives, from literal words."""
    calls = [dict(caller=caller, request=(REQUEST, word), reply=(REPLY, *answer))
             for caller, word, answer in answers]
    return dict(calls=calls, trace_count=len(calls), results=results, store=store)


class CheckRun(unittest.TestCase):
    def setUp(self):
        # B0 absent. A admits 1-11 and B its default of 1-4.
        self.calls = [("A", 0, (2, 11)), ("B", 1, (1, 0)), ("A", 512, (1, 0)), ("A", 1, (0, 0))]
        self.results = {"A": (2, 2, 11, 1, 11, 29, 66, 2, 1, 0, 0, 0),
                        "B": (2, 1, 0, 3, 4, 36, 10, 0, *[UNSET] * 4)}
        self.store = struct.pack("<12I", 1, 11, 1, 111, 0, 0, 0, 22, 1, 222, 0, 0).hex()

    def check(self):
        check_run("b0_absent", "queue", run(self.calls, self.results, self.store))

    def test_expected_run(self):
        self.check()

    def test_denial_that_shows_absence(self):
        self.calls[3] = ("A", 1, (1, 0))
        self.assertRaisesRegex(Mismatch, "A: other replies", self.check)

    def test_missing_treated_as_zero(self):
        self.results["B"] = (2, 1, 0, 2, 0, 40, 0, 0, *[UNSET] * 4)
        self.assertRaisesRegex(Mismatch, "B: recorded", self.check)

    def test_another_changed_cell(self):
        self.store = self.store.replace("6f", "70")
        self.assertRaisesRegex(Mismatch, "store is", self.check)


if __name__ == "__main__":
    unittest.main()
