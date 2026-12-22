"""Offline controls. These exercise instruction semantics without the image hash gate."""

import struct
import unittest

from release_build import plan
from setup_fixture import CODE, change
from setup_machine import prove, prove_single


class MachineTests(unittest.TestCase):
    def test_all_prefixes(self):
        with self.assertRaises(ValueError):
            prove_single(CODE, plan())
        result = prove(CODE, plan())
        self.assertEqual(result["calls"], 31)
        self.assertEqual(result["error_stops"], 31)
        self.assertEqual(result["wrong_boot_stops"], 1)
        self.assertEqual(result["final_return_stops"], 1)
        self.assertEqual(result["plan_reads"], 342)
        self.assertEqual(result["ipc_writes"], 155)

    def test_distinct_full_width_lanes(self):
        # The machine theorem is about marshalling, independent of whether
        # these synthetic services and arguments would pass the policy gate.
        words = [31]
        for i in range(31):
            record = [(1 << 63) + i * 11 + j for j in range(11)]
            record[1] = ((1 << 51) + i) << 12 | 3 << 7 | 6
            words.extend(record)
        data = struct.pack("<342Q", *words).ljust(4096, b"\0")
        self.assertEqual(prove(CODE, data)["calls"], 31)
        with self.assertRaisesRegex(ValueError, "record"):
            prove(change(0x94, 0xf901d5cc), data)  # store x12 in place of cap x13

    def test_semantic_controls(self):
        for offset, op, reason in (
            (0x04, 0x9140093f, "stack"),             # sp one page too low
            (0x14, 0x913f6509, "BootInfo"),          # compare against wrong pointer
            (0x1c, 0x54000021, "stop"),              # bad pointer falls through
            (0x28, 0xf9480149, "plan read"),         # load outside plan
            (0x94, 0xf901d1cd, "IPC"),               # store first cap at word 121
            (0xa0, 0xaa1003e6, "unknown"),           # arbitrary x16 as reply
            (0xac, 0xf900010c, "IPC"),               # overwrite word 5
            (0xb4, 0xa9428963, "record"),            # wrong message pair
            (0x60, 0x92800027, "ABI"),               # x7 selects a different syscall
            (0xbc, 0xd4000021, "unsupported"),       # svc #1
            (0xc0, 0xf140083f, "tag"),               # misclassify 4096..8191
            (0xc4, 0x54000188, "tag"),               # b.hi loses exactly 4096
            (0xcc, 0xaa0003eb, "unknown"),           # use clobbered x0 as next pointer
            (0xd0, 0x54000028, "incomplete"),        # finish after first call
            (0xd0, 0x14000000, "bound"),             # no progress
        ):
            with self.subTest(offset=offset, op=op), self.assertRaisesRegex(ValueError, reason):
                prove(change(offset, op), plan())

    def test_every_stop_is_closed(self):
        for offset in range(0xd4, 0xfc, 4):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "stop"):
                prove(change(offset, 0xd4000001), plan())

    def test_inputs(self):
        page = plan()
        for text, data in ((CODE[:-1], page), (CODE, page[:-1]), (CODE[:-1] + b"x", page),
                           (CODE, b"\x1e" + page[1:]), (CODE, b"\x20" + page[1:])):
            with self.assertRaises(ValueError):
                prove(text, data)
        for index in range(31):
            offset = 16 + index * 88
            with self.subTest(index=index), self.assertRaises(ValueError):
                prove(CODE, page[:offset] + b"\x07" + page[offset + 1:])
