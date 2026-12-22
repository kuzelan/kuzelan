"""Negative controls on synthetic physical memory for the SDK release profile."""

import struct
import unittest

from installed import Walker as Debug
from probe import PPTR_BASE
from release_walk import ASIDS, CURRENT, CURRENT_SC, HW_ASIDS, IDLE, IDLE_PTR, Walker


class ReleaseWalkTests(unittest.TestCase):
    def setUp(self):
        self.memory = {}

    def put(self, address, *words):
        for i, word in enumerate(words):
            self.memory[address + 8 * i] = word

    def read(self, address, size):
        return b"".join(struct.pack("<Q", self.memory.get(a, 0))
                        for a in range(address, address + size, 8))

    def test_distinct_tcb_layouts(self):
        self.put(0x60000000, 12 << 59 | (PPTR_BASE + 0x60000400))
        slots = Walker(self.read).slots(0x60000000, 1)
        self.assertEqual(slots[0], dict(type="tcb", pa=0x60000400))
        with self.assertRaisesRegex(ValueError, "unaligned"):
            Debug(self.read).slots(0x60000000, 1)

    def test_asid_and_reverse_mapping(self):
        pool = 0x60030000
        root = 0x60040000
        threads = {"initialiser": {"slots": {1: dict(asid=1, pa=root)}}}
        slots = {6: dict(type="asid_pool", pa=pool)}
        self.put(ASIDS, PPTR_BASE + pool)
        self.put(pool + 8, PPTR_BASE + root + 7)
        self.put(HW_ASIDS + 8, 1)
        self.assertEqual(Walker(self.read)._asids(slots, threads), {1: root})
        self.put(HW_ASIDS + 8, 2)
        with self.assertRaisesRegex(ValueError, "VMID"):
            Walker(self.read)._asids(slots, threads)
        self.put(ASIDS + 8, PPTR_BASE + pool)
        with self.assertRaisesRegex(ValueError, "pool"):
            Walker(self.read)._asids(slots, threads)

    def test_pending_peer_or_disconnected_cycle(self):
        tcb, sc = PPTR_BASE + 0x60050400, 0x60051000
        self.put(IDLE, IDLE_PTR)
        self.put(CURRENT, tcb)
        self.put(CURRENT_SC, PPTR_BASE + sc)
        walker = Walker(self.read)
        self.put(0x60035ff8, tcb)  # last entry in ksReadyQueues
        with self.assertRaisesRegex(ValueError, "scheduler queue"):
            walker._kernel(tcb, dict(sc=sc))
        self.put(0x60035ff8, 0)
        walker.links = {32: dict(prev=64, next=64), 64: dict(prev=32, next=32)}
        with self.assertRaisesRegex(ValueError, "cycle"):
            walker._kernel(tcb, dict(sc=sc))

    def test_unexpected_tcb_attachments(self):
        pa = 0x60050400
        self.put(pa + 0x340, 1)
        for offset in (0x338, 0x348, 0x360, 0x368, 0x3a8, 0x3b8):
            with self.subTest(offset=offset):
                self.put(pa + offset, PPTR_BASE + 0x60051000)
                with self.assertRaisesRegex(ValueError, "attachment"):
                    Walker(self.read)._thread("task", PPTR_BASE + pa, 1)
                self.put(pa + offset, 0)


if __name__ == "__main__":
    unittest.main()
