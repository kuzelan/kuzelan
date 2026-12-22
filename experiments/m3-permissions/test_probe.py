"""Synthetic M3.2 samples. None of these mutations changes the guest image."""

import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import probe


ENTRY = bytes(range(64))
FRAME = 0x602AA000
SLOT = 0x60000020
LEAF = 0x602B9000


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.contract = json.loads(Path(__file__).with_name("contract.json").read_text())
        # Physical addresses, independently specified little-endian words.
        words = {
            0x6003C928: (0x80602BD800,),  # current TCB
            0x602BD000: (0x500300403015F800, 0, 0, 0, 0x4C00000000000000, 0x2008060008000),
            0x602BF000: (0x5624804030000000, 0),  # second CNode
            SLOT: (0x34000080602BFA00, 0),  # receive, badge zero
            0x60008000: (0x602B5003,),
            0x602B5008: (0x602B9003,),
            LEAF: (0x4000000602AA47F,),
        }
        self.memory = {}
        for addr, values in words.items():
            self.memory.update(enumerate(struct.pack(f"<{len(values)}Q", *values), addr))
        self.memory.update(enumerate(ENTRY, FRAME))

    def read(self, address, size):
        data = bytearray()
        for pos in range(address, address + size):
            if pos not in self.memory:
                break
            data.append(self.memory[pos])
        return bytes(data)

    def flip(self, addr, bit):
        pos = addr + bit // 8
        return patch.dict(self.memory, {pos: self.memory[pos] ^ (1 << (bit % 8))})

    def test_receive_and_executable_text(self):
        sample = probe.inspect_task(self.read, ENTRY)
        self.assertEqual(sample["notification"], 0x602BFA00)
        self.assertEqual(sample["rights"], ["receive"])
        self.assertEqual(sample["badge"], 0)
        self.assertEqual(sample["frame"], FRAME)
        self.assertEqual(sample["mapping"], ["read", "execute"])
        self.assertIsNone(probe.compare(sample, self.contract))

    def test_changed_permissions_are_rejected(self):
        for name, addr, bit in [
            ("additional send", SLOT, 57), ("missing receive", SLOT, 58),
            ("unexpected badge", SLOT + 8, 0), ("writable text", LEAF, 7),
            ("unreadable text", LEAF, 6), ("execute never", LEAF, 54),
        ]:
            with self.subTest(name=name), self.flip(addr, bit):
                with self.assertRaises(ValueError):
                    probe.compare(probe.inspect_task(self.read, ENTRY), self.contract)

    def test_unsupported_or_inconsistent_state(self):
        for name, addr, bit in [
            ("misaligned TCB", 0x6003C928, 0), ("wrong CNode tag", 0x602BD000, 59),
            ("unsupported guard", 0x602BF000, 53), ("wrong cap type", SLOT, 59),
            ("unmapped VSpace", 0x602BD020, 58), ("block", 0x602B5008, 1),
            ("invalid leaf", LEAF, 0), ("wrong code", FRAME + 63, 0),
        ]:
            with self.subTest(name=name), self.flip(addr, bit):
                with self.assertRaises(ValueError):
                    probe.inspect_task(self.read, ENTRY)

    def test_short_reads(self):
        for addr in (0x6003C928, 0x602BD000, SLOT + 15, LEAF + 7, FRAME + 63):
            with self.subTest(missing=hex(addr)), patch.dict(self.memory):
                del self.memory[addr]
                with self.assertRaises(ValueError):
                    probe.inspect_task(self.read, ENTRY)


if __name__ == "__main__":
    unittest.main()
