"""Challenge trial attribution, fault causes and measured effects."""

from copy import deepcopy
import struct
import unittest
from unittest.mock import Mock

import debug_trial
import enforcement
from observer import kernel_stop
from probe import require
import trial_image as image
import trial_policy as policy


class EnforcementTests(unittest.TestCase):
    def test_programs_and_pins(self):
        self.assertEqual(set(image.CASES), set(image.IMAGES))
        self.assertEqual(len(set(image.IMAGES.values())), len(image.CASES)-1)
        for case in ("signal", "extra", "restored"):
            self.assertEqual(image.program(case), (0xd2800020, 0x92800087, 0xd4000001))
        self.assertEqual(struct.pack("<3I", *image.program("halt"), image.STOP), debug_trial.PROGRAM)
        for case in image.CASES:
            with self.assertRaisesRegex(ValueError, "unreviewed enforcement image"):
                image.inspect(bytes(4096), case, {})

    def test_kernel_stop(self):
        pc = policy.KERNEL["decode"][0]
        remote = Mock()
        for mode in range(32):
            remote.packet.return_value = (bytes(256) + struct.pack("<QI", pc, mode)).hex().encode()
            if mode in (8, 9):
                self.assertEqual(kernel_stop(remote, pc)[32], pc)
            else:
                with self.assertRaisesRegex(ValueError, "wrong execution context"):
                    kernel_stop(remote, pc)

    def test_missing_or_reordered_trials(self):
        for names in (image.CASES[:-1], reversed(image.CASES)):
            with self.assertRaisesRegex(ValueError, "wrong trial sequence"):
                enforcement.compare(dict.fromkeys(image.CASES), dict.fromkeys(names))


def challenge(images, runs):
    """Every change must fail for its intended reason on a fresh measured copy."""
    rejected = []

    def reject(label, reason, check):
        try:
            check()
        except ValueError as exc:
            require(str(exc) == reason, f"wrong failure for {label}: {exc}")
            rejected.append(label)
        else:
            raise ValueError("accepted " + label)

    def change(case, label, reason, mutate):
        record = runs[case]
        trial = deepcopy(record["trial"])
        mutate(trial)
        reject(label, reason, lambda: policy.verify(case, trial, record["embedded"]))

    for case, record in runs.items():
        for stop in record["trial"]["kernel"]:
            change(case, case + " missing " + stop, "missing or unexpected kernel stop",
                   lambda t: t["kernel"].pop(stop))
    change("private", "bad readback", "wrong readback",
           lambda t: t.update(final=t["request"][:16] + t["final"][16:]))
    change("write", "text changed", "unexpected page effect",
           lambda t: t["after"].update(text="changed"))
    change("execute", "marker executed", "wrong saved task context",
           lambda t: t["kernel"]["abort"].update(saved=t["request"][:15] + (0x77,)))
    change("unmapped", "wrong address", "wrong abort syndrome or address",
           lambda t: t["kernel"]["data"].update(regs=replace(t["kernel"]["data"]["regs"], policy.layout.ESR_INDEX + 1, image.DATA)))
    change("write", "translation instead", "wrong abort syndrome or address",
           lambda t: t["kernel"]["data"].update(regs=replace(t["kernel"]["data"]["regs"], policy.layout.ESR_INDEX, 0x938a0047)))
    change("empty", "wrong slot", "wrong invocation lookup",
           lambda t: t["kernel"]["decode"].update(regs=replace(t["kernel"]["decode"]["regs"], 2, 1)))
    change("signal", "wrong privilege", "wrong kernel stop",
           lambda t: t["kernel"]["rights"].update(regs=replace(t["kernel"]["rights"]["regs"], 33, 0)))
    change("signal", "wrong caller", "wrong saved task context",
           lambda t: t["kernel"]["rights"].update(current=0))
    change("signal", "wrong rejection", "wrong capability error",
           lambda t: t["kernel"]["result"].update(error_type=0))
    change("extra", "wrong object", "wrong signal decision",
           lambda t: t["kernel"]["signal"].update(regs=replace(t["kernel"]["signal"]["regs"], 0, 0)))
    change("extra", "already active", "wrong initial state",
           lambda t: t["before"].update(notification=(2, 0, 0, 0, 0)))
    change("extra", "no pending signal", "wrong notification effect",
           lambda t: t["after"].update(notification=(0,)*5))
    change("restored", "unexpected signal", "wrong notification effect",
           lambda t: t["after"].update(notification=(2, 0, 0, 0, 0)))
    change("halt", "unrelated idle", "missing inactive task",
           lambda t: t["after"].update(status=1))
    change("halt", "different syscall", "wrong unknown syscall",
           lambda t: t["kernel"]["fault"].update(fault=(2, 0)))
    for case in image.CPU:
        change(case, case + " wrong syndrome", "wrong CPU access fault",
               lambda t: t["kernel"]["syndrome"].update(
                   regs=replace(t["kernel"]["syndrome"]["regs"], 25, 0)))
    change("write_cval", "changed timer", "unexpected CPU state",
           lambda t: t["after"]["cpu"].update(CNTP_CVAL_EL0=90))
    stale = dict(runs, restored=dict(runs["signal"], case="restored"))
    reject("stale restoration", "missing fresh restoration", lambda: enforcement.compare(images, stale))
    return rejected


def replace(items, index, value):
    return items[:index] + (value,) + items[index+1:]
