"""Synthetic challenges to the startup checker, without QEMU or private inputs."""

import unittest

from policy import Mismatch
from startup import (ALIAS_LOAD, POST_SUSPEND, SUSPEND_STORE, alias_trap,
                     retired_self_suspend, validate_pre_tcb)
from startup_model import (COMPLETE, ROLES, SLOTS, TOTAL, check_authority,
                           check_history, complete_retry, explore, invariant,
                           partial_retype_cut, preempted_retry)
from startup_effects import (KERNEL_ARCHIVE, KERNEL_PP, KERNEL_REVISION,
                             LABELS, RETRY_CALLS, TCB_CALLS,
                             check_kernel_source, ledger)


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

    def test_partial_retype_is_not_an_atomic_failure(self):
        cut = partial_retype_cut(0, 0, 0, 4, 3)
        self.assertTrue(cut["stopped"])
        self.assertFalse(cut["completed_retype"])
        self.assertEqual(cut["untyped_free_index"], 3)
        with self.assertRaisesRegex(Mismatch, "release before complete setup"):
            partial_retype_cut(0, 1, 0, 4, 3)
        with self.assertRaisesRegex(Mismatch, "not a partial untyped reset"):
            partial_retype_cut(1, 0, 0, 4, 3)

    def test_retained_effect_retries_same_call(self):
        self.assertEqual(len(RETRY_CALLS), 70)
        for index, label, effect in (
            (1, 1, {"free_index_decreased": True, "objects_created": False}),
            (135, 5, {"tcb_slots_may_change": [0, 1, 2]}),
            (137, 8, {"tcb_slots_may_change": [3],
                      "priority_or_sc_may_change": True}),
            (139, 9, {"tcb_slots_may_change": [4]}),
        ):
            cut = preempted_retry(index, label, 0, 0, 0, 0, effect)
            self.assertEqual(cut["retry_at"], index)
            self.assertEqual(cut["retained_effect"], effect)
            self.assertEqual(complete_retry(cut, index, 1, 0)["next_call"], index + 1)
            with self.assertRaisesRegex(Mismatch, "preempted call was skipped"):
                complete_retry(cut, index + 1, 1, 0)
            with self.assertRaisesRegex(Mismatch, "partial setup made child runnable"):
                preempted_retry(index, label, 0, 0, 0, 0, effect,
                                effect_target_state=2)
            with self.assertRaisesRegex(Mismatch, "release during partial setup"):
                preempted_retry(index, label, 0, 0, 0, 0, effect,
                                effect_released=1)

    def test_pre_tcb_slots_fail_closed(self):
        self.assertEqual(len(TCB_CALLS), 12)
        kinds = {0: "cnode", 1: "vspace", 2: "frame", 3: "endpoint"}
        for index, (cptr, label, occupied) in TCB_CALLS.items():
            call = [0, cptr, label << 12, [], []]
            slots = {i: {"type": kinds[i]} for i in occupied}
            self.assertEqual(validate_pre_tcb(index, call, {"type": "tcb", "pa": 1024},
                                              0, slots)["state"], 0)
            with self.assertRaisesRegex(Mismatch, "old slots or target activity"):
                validate_pre_tcb(index, call, {"type": "tcb", "pa": 1024}, 2, slots)
            with self.assertRaisesRegex(Mismatch, "old slots or target activity"):
                validate_pre_tcb(index, call, {"type": "tcb", "pa": 1024}, 0,
                                 {**slots, 4: {"type": "endpoint"}})

    def test_effect_ledger_fails_closed(self):
        self.assertEqual(len(LABELS), 17)
        self.assertEqual(sum(row[1] for row in LABELS.values()), TOTAL)
        with self.assertRaisesRegex(Mismatch, "source"):
            check_kernel_source({"revision": "different", "archive": "",
                                 "cases": {"restricted": {"sha256": {"kernel_all_pp.c": ""}}}})
        with self.assertRaisesRegex(Mismatch, "incomplete startup effects ledger"):
            ledger([], {"revision": KERNEL_REVISION, "archive": KERNEL_ARCHIVE,
                        "cases": {"restricted": {"sha256": {"kernel_all_pp.c": KERNEL_PP}}}})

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

    def test_self_suspend_requires_pinned_store_target_and_inactive_state(self):
        initialiser = 0xbfc07400
        regs = [0] * 34
        regs[12] = (1 << 39) + initialiser
        regs[32] = POST_SUSPEND
        regs[33] = 8
        self.assertEqual(retired_self_suspend(regs, initialiser, initialiser, 0,
                                              SUSPEND_STORE)["state"], 0)
        regs[32] += 4
        with self.assertRaisesRegex(Mismatch, "post-store stop missing"):
            retired_self_suspend(regs, initialiser, initialiser, 0, SUSPEND_STORE)
        regs[32] = POST_SUSPEND
        regs[12] += 1024
        with self.assertRaisesRegex(Mismatch, "targeted another thread"):
            retired_self_suspend(regs, initialiser, initialiser, 0, SUSPEND_STORE)
        regs[12] -= 1024
        with self.assertRaisesRegex(Mismatch, "targeted another thread"):
            retired_self_suspend(regs, initialiser, initialiser + 1024, 0, SUSPEND_STORE)
        with self.assertRaisesRegex(Mismatch, "not inactive"):
            retired_self_suspend(regs, initialiser, initialiser, 2, SUSPEND_STORE)
        with self.assertRaisesRegex(Mismatch, "state store changed"):
            retired_self_suspend(regs, initialiser, initialiser, 0, b"\x00" * 4)
