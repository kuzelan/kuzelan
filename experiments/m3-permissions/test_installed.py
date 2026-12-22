"""Malformed or incomplete observations must never yield a clean inspection."""

import struct
import unittest

from installed import IDLE, capability, Walker
from probe import CURRENT, PAGE, PPTR_BASE


class DecoderTests(unittest.TestCase):
    def test_unknown_type(self):
        with self.assertRaises(ValueError):
            capability(31 << 59, 0)

    def test_nonzero_null(self):
        with self.assertRaises(ValueError):
            capability(0, 1)

    def test_short_read(self):
        with self.assertRaises(ValueError):
            Walker(lambda pa, n: bytes(n - 1)).slots(0x61000000, 512)

    def test_last_slot(self):
        def read(pa, n):
            data = bytearray(n)
            if pa + n == 0x61004000:
                struct.pack_into("<Q", data, n - 32, 0x36000080602BFA00)
            return bytes(data)
        caps = Walker(read).slots(0x61000000, 512)
        self.assertEqual(list(caps), [511])
        self.assertEqual(caps[511]["rights"], ["receive", "send"])

    def test_partial_mapping(self):
        with self.assertRaises(ValueError):
            Walker(lambda pa, n: b"").space(0x61000000)

    def test_debug_fault_and_lookup_words(self):
        # A complete four-thread list. A malformed word must be the only reason
        # for rejection, even when the fault tag itself is zero.
        memory = {}

        def put(pa, *words):
            for index, word in enumerate(words):
                memory[pa + index * 8] = word

        def read(pa, size):
            return b"".join(struct.pack("<Q", memory.get(a, 0))
                            for a in range(pa, pa + size, 8))

        roles = ("task", "monitor", "initialiser", "idle")
        tcbs = [0x61000800 + i * PAGE for i in range(4)]
        task, monitor, _, idle = pointers = [PPTR_BASE + pa for pa in tcbs]
        put(IDLE, idle, task, PPTR_BASE + 0x62000000)
        put(CURRENT, task)
        for i, pa in enumerate(tcbs):
            sc = 0x62000000 + i * 128
            put(pa - 2048 + 160, pointers[i+1] if i < 3 else 0, pointers[i-1] if i else 0)
            put(pa + 0x3f8, (1, 3, 0, 7)[i])
            put(pa + 0x458, PPTR_BASE + sc)
            put(sc + 24, pointers[i])
            put(sc + 64, 2, 0, 1, 0)
        self.assertEqual(set(Walker(read).threads(task, monitor)), set(roles))
        for role, pa in zip(roles, tcbs):
            for offset, words in ((0x420, (2, 291)), (0x420, (1,)), (0x428, (1,)),
                                  (0x430, (1,)), (0x438, (1,))):
                with self.subTest(role=role, offset=offset, words=words):
                    put(pa + offset, *words)
                    with self.assertRaisesRegex(ValueError, f"{role} fault or lookup"):
                        Walker(read).threads(task, monitor)
                    put(pa + 0x420, 0, 0, 0, 0)
