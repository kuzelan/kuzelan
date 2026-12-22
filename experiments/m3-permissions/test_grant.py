"""M3.3 controls. Only the pinned one-bit specimen may reach the guest experiment."""

from copy import deepcopy
import unittest

import grant
import guest_abi
from probe import PAGE, PPTR_BASE, require
import single_build
import single_observer
import single_policy
from test_single_observer import boot_controls


class GrantTests(unittest.TestCase):
    def test_change_only_send(self):
        clean = single_build.plan()
        changed = grant.add_send(clean)
        self.assertEqual([i for i in range(PAGE) if clean[i] != changed[i]], [0x730])
        self.assertEqual((clean[0x730], changed[0x730]), (2, 3))
        calls = guest_abi.decode_calls(changed, expected=24)
        self.assertEqual(calls[20], (264, 21, [2], [1, 6, 265, 64, 3]))
        with self.assertRaisesRegex(ValueError, "grant"):
            single_policy.check_calls(single_policy.contract(), calls)
        for bad in (clean[:-1], clean + b"x", changed, bytes(PAGE)):
            with self.assertRaises(ValueError):
                grant.add_send(bad)

    def test_reject_any_other_plan(self):
        clean = single_build.plan()
        for i in range(PAGE):
            altered = bytearray(clean)
            altered[i] ^= 1
            with self.assertRaises(ValueError):
                grant.add_send(bytes(altered))

    def test_rights_from_physical_slot(self):
        expected = single_policy.contract()["task"]["slots"]["1"]
        pa = 0x60259800
        low = (6 << 59) | (1 << 58) | (PPTR_BASE + pa)
        self.assertEqual(single_observer.notification_rights((low, 0), pa, expected), ["receive"])
        self.assertEqual(single_observer.notification_rights((low | (1 << 57), 0), pa, expected),
                         ["receive", "send"])
        for words in ((low, 1), (low + 64, 0), (low ^ (1 << 59), 0), (0, 0)):
            with self.assertRaises(ValueError):
                single_observer.notification_rights(words, pa, expected)


def challenge(clean, extra, restored):
    """Challenge copies of actual observations. Never change the contract or the guest."""
    rejected = []

    def reject(label, reason, check):
        try:
            check()
        except ValueError as exc:
            require(reason in str(exc), f"wrong rejection for {label}: {exc}")
            rejected.append(label)
        else:
            raise ValueError(f"accepted {label}")

    live, spec = extra["live"], extra["embedded"]

    for label, reason, change in boot_controls():
        altered = deepcopy(live)
        change(altered["boot"])
        reject("extra " + label, reason, lambda: grant.rejection(altered, spec))
        # The enforcement path stops before executing the task.
        reject("entry " + label, reason, lambda: single_observer.inspect_entry(altered, spec))

    def remove_send(stop):
        # Make both physical reads agree on a narrower capability.
        low, high = stop["slot_words"]
        stop["slot_words"] = (low & ~(1 << 57), high)
        node = guest_abi.original(stop)[264]["pa"]
        stop["cnodes"][node]["slots"][1]["rights"] = ["receive"]

    for name in ("before", "landing", "entry", "wait"):
        altered = deepcopy(live)
        remove_send(altered[name])
        reject("send missing at " + name, "inconsistent task rights",
               lambda: grant.rejection(altered, spec))

    altered = deepcopy(live)
    for name in ("before", "landing", "entry", "wait"):
        remove_send(altered[name])
    reject("send only in boot table", "missing installed extra send",
           lambda: grant.rejection(altered, spec))
    reject("missing wait", "incomplete handover", lambda:
           grant.rejection({k: v for k, v in live.items() if k != "wait"}, spec))
    reject("clean invocation", "setup invocation drift", lambda:
           grant.rejection(dict(live, trace=clean["live"]["trace"]), spec))
    reject("wrong boot plan", "loaded setup or task differs", lambda:
           grant.rejection(dict(live, boot=clean["live"]["boot"]), spec))

    for label, reason, change in (
        ("wrong notification", "notification identity", lambda s:
         s.update(slot_words=(s["slot_words"][0] + 64, 0))),
        ("badge", "notification identity", lambda s: s.update(slot_words=(s["slot_words"][0], 1))),
        ("old root", "wrong TCB", lambda s: s["user"]["slots"].update({0: guest_abi.original(s)[2]})),
        ("second change", "scheduling changed", lambda s: s["user"].update(priority=1)),
    ):
        altered = deepcopy(live)
        change(altered["entry"])
        reject(label, reason, lambda: grant.rejection(altered, spec))

    # A consistent pair of observations must still be denied by the clean
    # policy even when the embedded and traced input look completely clean.
    altered = deepcopy(clean["live"])
    for name in ("before", "landing", "entry", "wait"):
        stop = altered[name]
        node = guest_abi.original(stop)[264]["pa"]
        stop["slot_words"] = live[name]["slot_words"]
        stop["cnodes"][node]["slots"][1]["rights"] = ["receive", "send"]
    reject("unplanned installed send", "task authority",
           lambda: single_observer.verify(altered, clean["embedded"]))
    reject("reused result", "reused baseline result", lambda: grant.compare(clean, extra, clean))
    reject("unrestored image", "wrong image sequence", lambda: grant.compare(clean, extra, extra))
    reject("unrestored slot", "clean authority not restored", lambda:
           grant.compare(clean, extra, dict(restored, comparison=extra["comparison"])))
    reject("missing proof", "clean proof not reproduced", lambda:
           grant.compare(clean, extra, dict(restored, proof=None)))
    reject("proof on control", "no control proof", lambda:
           grant.compare(clean, dict(extra, proof=clean["proof"]), restored))
    return rejected

