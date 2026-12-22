"""Synthetic MCS RAM at each stop. No guest changes or pre-recorded traces."""

import struct
import unittest

from probe import PPTR_BASE
from release_walk import CURRENT, CURRENT_SC, Walker
import schedule_observer as observer


ROOT = 0x70000000
TCB = 0x71000400
SC = 0x71000800
BASE = 0x60250000
BOOT = dict(threads=dict(initialiser=dict(pa=TCB, sc=SC, slots={
    0: dict(type="cnode", pa=ROOT, radix=17, guard=0, guard_bits=47)})),
    boot_root=ROOT, cnodes={ROOT: dict(slots={51: dict(pa=BASE)})})


def snapshot(call, change=None):
    mem = {}

    def put(pa, *words):
        for i, value in enumerate(words):
            mem[pa + 8*i] = value

    def read(pa, size):
        return b"".join(struct.pack("<Q", mem.get(p, 0)) for p in range(pa, pa + size, 8))

    def cnode(pa, radix, guard):
        return 10 << 59 | guard << 53 | radix << 47 | (PPTR_BASE + pa) >> 1

    put(CURRENT, PPTR_BASE + TCB)
    put(CURRENT_SC, PPTR_BASE + SC)
    put(observer.TIME, 1000 + call)
    put(observer.SCHEDULE, 2**56 - 1)
    put(SC + 24, PPTR_BASE + TCB)
    put(SC + 64, 2, 0, 1, 0, 1000, 312500, 1000, 0)
    put(TCB + 0x340, 1)
    put(TCB + 0x390, 255, 255, PPTR_BASE + SC)
    put(TCB - 1024, cnode(BASE + 0xa000, 6, 58) if call == 31 else cnode(ROOT, 17, 47))
    put(TCB - 1024 + 32, 9 << 59 | 1 << 58, 1 << 48 | PPTR_BASE + 0x72000000)
    put(TCB - 1024 + 64, 1 << 59 | 1 << 7, PPTR_BASE + 0x73000000)
    if call:
        peer = PPTR_BASE + BASE + 0x9400
        put(ROOT + 264 * 32, 12 << 59 | peer)
        put(ROOT + 265 * 32, cnode(BASE + 0x9800, 6, 0))
        put(ROOT + 266 * 32, cnode(BASE + 0xa000, 6, 0))
        if call >= 30:
            put(BASE + 0x9400 + 0x340, 2, 2)
            put(observer.QUEUES, peer, peer)
            put(observer.BITMAPS, 1)
            put(observer.BITMAPS + 19 * 8, 1)
    if change:
        mem.update(change)
    return observer.sample(Walker(read), BOOT, call)


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.trace = [snapshot(i) for i in (0, 29, 30, 31)]
        observer.validate(self.trace, BOOT)

    def test_refill_boundary(self):
        self.trace[2].update(head=1300, tail=311200, consumed=50)
        observer.validate(self.trace, BOOT)
        for changes in (dict(head=1299, tail=311201), dict(consumed=51), dict(ready=1040),
                        dict(period=10), dict(now=1028), dict(now=2**63), dict(tail=0)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                observer.validate([*self.trace[:2], {**self.trace[2], **changes}, self.trace[3]], BOOT)

    def test_missing_or_reordered_stops(self):
        for i in range(4):
            with self.assertRaises(ValueError):
                observer.validate(self.trace[:i] + self.trace[i + 1:], BOOT)
        with self.assertRaises(ValueError):
            observer.validate(self.trace[::-1], BOOT)

    def test_hidden_scheduler_changes(self):
        for address in (observer.ACTION, observer.DOMAIN, observer.INDEX, observer.RELEASE_QUEUE,
                        observer.SCHEDULE + 8, observer.QUEUES + 8191*8, observer.BITMAPS + 8,
                        CURRENT_SC, SC, SC + 24, TCB + 0x348, TCB + 0x398):
            with self.subTest(address=address), self.assertRaises(ValueError):
                changed = snapshot(30, {address: 1})
                observer.validate([*self.trace[:2], changed, self.trace[3]], BOOT)

    def test_child_and_detachment(self):
        for field in self.trace[2]["child"]:
            changed = self.trace[2].copy()
            child = changed["child"].copy()
            child[field] ^= 1
            changed["child"] = child
            with self.subTest(field=field), self.assertRaises(ValueError):
                observer.validate([*self.trace[:2], changed, self.trace[3]], BOOT)
        self.trace[3]["root"] = self.trace[2]["root"]
        with self.assertRaisesRegex(ValueError, "root switch"):
            observer.validate(self.trace, BOOT)
