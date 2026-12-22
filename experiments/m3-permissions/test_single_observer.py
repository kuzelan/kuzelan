"""Host-only challenges for the single-user-thread observation gate."""

from copy import deepcopy
import unittest

from probe import PPTR_BASE, require
from guest_abi import decode_calls, original
from single_build import plan
from single_observer import check_entry, check_translation, verify
import single_policy


class SingleObserverTests(unittest.TestCase):
    def test_contract_covers_all_calls(self):
        calls = decode_calls(plan(), expected=24)
        policy = single_policy.contract()
        single_policy.check_calls(policy, calls)
        for index in range(len(calls)):
            with self.subTest(index=index), self.assertRaises(ValueError):
                changed = calls.copy()
                changed[index] = (0, 0, [], [])
                single_policy.check_calls(policy, changed)

    def test_entry_registers_flags_and_mode(self):
        clean = (0,)*31 + (0xffffffe000, 0x400200, 0x140)
        check_entry(clean)
        for i in range(len(clean)):
            with self.subTest(register=i), self.assertRaises(ValueError):
                dirty = list(clean)
                dirty[i] ^= 1
                check_entry(tuple(dirty))
        for bit in range(28, 32):
            with self.subTest(flag=bit), self.assertRaises(ValueError):
                check_entry(clean[:-1] + (clean[-1] | (1 << bit),))

    def test_assigned_before_first_use(self):
        caps = {3: dict(pa=0x70000000), 256: dict(pa=0x60250000)}
        for before in (True, False):
            snap = dict(asids={1: PPTR_BASE + 0x70000007,
                               2: PPTR_BASE + (0x60250001 if before else 0x6025000b)},
                        vmids={1: 1} if before else {1: 1, 2: 2})
            check_translation(snap, caps, before)
            with self.assertRaises(ValueError):
                check_translation(snap, caps, not before)
            snap["vmids"][3] = 2
            with self.assertRaises(ValueError):
                check_translation(snap, caps, before)


def boot_controls():
    """Use the same corruptions on clean, restored and extra-send observations."""
    def page(boot, va=0x405000):
        return boot["spaces"]["initialiser"]["pages"][va]

    def root(boot):
        return boot["threads"]["initialiser"]

    return (
        ("missing IPC rights", "incomplete handover", lambda b: page(b).pop("rights")),
        ("read-only IPC", "initialiser boot frame", lambda b: page(b).update(rights=["read"])),
        ("uncached IPC", "initialiser boot frame", lambda b: page(b).update(cached=False)),
        ("missing IPC page", "boot mappings", lambda b:
         b["spaces"]["initialiser"]["pages"].pop(0x405000)),
        ("wrong IPC frame", "boot IPC or BootInfo capability", lambda b:
         page(b).update(pa=original(b)[9]["pa"])),
        ("missing IPC cap rights", "boot IPC or BootInfo capability", lambda b:
         original(b)[10].pop("rights")),
        ("read-only BootInfo cap", "boot IPC or BootInfo capability", lambda b:
         original(b)[9].update(rights=["read"])),
        ("executable BootInfo", "initialiser boot frame", lambda b:
         page(b, 0x406000)["rights"].append("execute")),
        ("non-executable setup", "initialiser boot frame", lambda b:
         page(b, 0x400000).update(rights=["read", "write"])),
        ("wrong live PC", "boot PC, mode or BootInfo", lambda b:
         b.update(regs=b["regs"][:32] + (0, 0))),
        ("missing CPU setting", "unexpected platform authority", lambda b: b["cpu"].pop("CNTKCTL_EL1")),
        ("cache enabled", "unexpected platform authority", lambda b: b["cpu"].update(SCTLR_EL1=0x34d59824)),
        ("wrong boot PC", "initialiser scheduling or entry", lambda b: root(b).update(pc=0)),
        ("wrong boot domain", "initialiser scheduling or entry", lambda b: root(b).update(domain=1)),
        ("wrong boot TCB", "boot TCB authority", lambda b: b.update(current=0)),
        ("boot notification", "boot TCB authority", lambda b: root(b).update(notification=1)),
        ("boot SC badge", "boot scheduling profile", lambda b: root(b).update(sc_badge=1)),
    )


def challenge(live, spec):
    """Require specific failures on altered copies of the measured run."""
    def reject(stop, reason, change):
        altered = deepcopy(live)
        change(altered[stop])
        try:
            verify(altered, spec)
        except ValueError as exc:
            require(reason in str(exc), f"wrong rejection for {reason}: {exc}")
        else:
            raise ValueError(f"accepted {stop} mutation: {reason}")

    for _, reason, change in boot_controls():
        reject("boot", reason, change)
    reject("boot", "boot scheduling profile", lambda s:
           s["threads"]["initialiser"].update(budget_ticks=312499))
    reject("trace", "missing setup call", lambda trace: trace.pop())
    for name in ("before", "landing", "entry", "wait"):
        reject(name, "unexpected platform authority", lambda s: s["cpu"].update(CNTKCTL_EL1=513))
        reject(name, "original authority", lambda s: original(s).update({266: original(s)[1]}))
        reject(name, "scheduling", lambda s: s["user"].update(sc=0))
        reject(name, "wrong TCB", lambda s: s["user"]["slots"].pop(2))
        reject(name, "VMID", lambda s: s["vmids"].clear())
        reject(name, "task authority", lambda s:
               s["cnodes"][original(s)[264]["pa"]]["slots"][1]["rights"].append("send"))
        reject(name, "alias", lambda s: s["spaces"]["task"]["pages"][0x400000].update(
            pa=original(s)[19]["pa"]))
        reject(name, "notification queue", lambda s: s.update(notification=()))
    for name in ("landing", "entry", "wait"):
        for i, cap in enumerate((2, 3, 10)):
            reject(name, "wrong TCB", lambda s: s["user"]["slots"].update({i: original(s)[cap]}))
    reject("landing", "wrong live code", lambda s: s.update(text=spec["hashes"][0]))
    reject("entry", "unclean", lambda s: s.update(regs=(1,) + s["regs"][1:]))
    reject("wait", "saved TLS", lambda s: s.update(tls=(1, 0)))
    reject("wait", "task contents", lambda s:
           s["spaces"]["task"]["pages"][0x401000].update(sha256=spec["hashes"][4]))
