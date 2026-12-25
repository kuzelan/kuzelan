"""Synthetic challenges to the startup checker, without QEMU or private inputs."""

import unittest

from policy import Mismatch
from startup import ALIAS_LOAD, alias_trap
from startup_model import COMPLETE, ROLES, SLOTS, TOTAL, check_authority, check_history, explore, invariant


def fixture():
    children = {}
    first = 0
    for i, role in enumerate(ROLES):
        size = 6 if role == "monitor" else 2
        children[role] = dict(original_slot=SLOTS[i], state=0, tcb=10+i,
                              leaf={1: dict(type="endpoint", rights=["receive"])},
                              space={0x200000 + v * 4096: {"pa": first + v}
                                     for v in range(size)})
        first += size
    pages = {0x253000 + i * 4096: {"pa": i} for i in range(12)}
    return {"children": children}, pages


class StartupTests(unittest.TestCase):
    def test_early_release(self):
        # Allow release just before the last root link.
        with self.assertRaisesRegex(Mismatch, "release before complete setup"):
            explore(COMPLETE & ~(1 << 15))

    def test_dispatch(self):
        invariant(COMPLETE, 1, 1)
        with self.assertRaisesRegex(Mismatch, "dispatch before"):
            invariant(COMPLETE, 1, 2)

    def test_short_history(self):
        with self.assertRaisesRegex(Mismatch, "incomplete call trace"):
            check_history([])

    def test_implicit_release(self):
        bad = [[0x22a47c, 212, 0x3026, [1, 36, 0x200000, 0xffffffe000], []]]
        with self.assertRaisesRegex(Mismatch, "register write"):
            check_history(bad * TOTAL)

    def test_setup_control(self):
        snapshot, pages = fixture()
        self.assertEqual(len(check_authority(snapshot, pages)), 12)
        for cap in (dict(type="untyped"), dict(type="tcb"),
                    dict(type="endpoint", rights=["grant"])):
            snapshot["children"]["B"]["leaf"][2] = cap
            with self.assertRaisesRegex(Mismatch, "setup or transfer"):
                check_authority(snapshot, pages)

    def test_monitor(self):
        snapshot, pages = fixture()
        snapshot["children"]["monitor"]["leaf"][11] = dict(type="tcb", pa=99)
        with self.assertRaisesRegex(Mismatch, "monitor controls"):
            check_authority(snapshot, pages)

    def test_store_in_image_alias(self):
        snapshot, pages = fixture()
        snapshot["children"]["service"]["space"][0x40000000] = dict(pa=99)
        pages[0x253000] = dict(pa=99)
        with self.assertRaisesRegex(Mismatch, "child image page"):
            check_authority(snapshot, pages)

    def test_alias(self):
        snapshot, pages = fixture()
        pages[0x24e000] = dict(pa=1)
        with self.assertRaisesRegex(Mismatch, "initialiser aliases"):
            check_authority(snapshot, pages)
        snapshot["children"]["B"]["space"][0] = dict(pa=0)
        with self.assertRaisesRegex(Mismatch, "child frame alias"):
            check_authority(snapshot, pages)

    def test_alias_watch_control_requires_exact_address_and_pc(self):
        regs = [0] * 34
        regs[32] = ALIAS_LOAD
        regs[0] = 0x253000
        alias_trap(b"T05thread:01;awatch:253000;", regs, 0x253000)
        for trap, pc in ((b"T05thread:01;awatch:24e000;", ALIAS_LOAD),
                         (b"T05thread:01;awatch:253000;", ALIAS_LOAD + 4),
                         (b"T05thread:01;watch:253000;", ALIAS_LOAD)):
            regs[32] = pc
            with self.assertRaisesRegex(Mismatch, "alias watch control failed"):
                alias_trap(trap, regs, 0x253000)
        regs[32] = ALIAS_LOAD
        with self.assertRaisesRegex(Mismatch, "alias watch control failed"):
            alias_trap(b"T05thread:01;awatch:253000;", regs, 0x25eff8)
