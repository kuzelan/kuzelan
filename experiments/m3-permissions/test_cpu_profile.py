"""Challenge CPU observations independently of the processor trials."""

from unittest import TestCase
from unittest.mock import Mock

import cpu_profile as cpu
import trial_image as image
import trial_policy as policy


class PlatformTests(TestCase):
    def test_coverage(self):
        contract = cpu.contract()
        self.assertEqual(contract["unlisted"], "unassessed")
        self.assertEqual(contract["incomplete"], "unknown")
        self.assertEqual(contract["at"], ["boot", "before", "landing", "entry", "wait"])
        self.assertEqual(len(contract["registers"]), 7)
        denied = contract["deny_el0"]
        self.assertEqual(len(denied), 13)
        self.assertEqual(denied, list(image.CPU))
        self.assertEqual(set(denied), set(policy.SYNDROMES))
        self.assertEqual(len(set(policy.SYNDROMES.values())), len(denied))
        for case in denied:
            self.assertIn(case, image.CASES)
            self.assertIn(case, policy.FATAL)
            self.assertEqual(policy.route(case), ("syndrome", "vcpu", "fault"))
            self.assertEqual(policy.request(case), (image.ENTRY + 12, image.CPU[case]))

    def test_complete_registers(self):
        expected = {k: int(v, 16) for k, v in cpu.contract()["registers"].items()}
        for stop in cpu.contract()["at"]:
            for register in expected:
                live = {s: {"cpu": expected.copy()} for s in cpu.contract()["at"]}
                cpu.check(live, through_wait=True)
                with self.assertRaises(ValueError):
                    cpu.check(live, through_wait=False, stock=True)
                live[stop]["cpu"][register] ^= 1
                with self.assertRaises(ValueError):
                    cpu.check(live, through_wait=True)
                live[stop]["cpu"].pop(register)
                with self.assertRaises(ValueError):
                    cpu.check(live, through_wait=True)

    def test_qemu_register_names(self):
        expected = {name: i for i, name in enumerate(cpu.contract()["registers"])}
        canonical = list(expected)
        legacy = ["SCTLR", "CNTKCTL", *canonical[2:]]
        remote = Mock()

        def resolve(names, width=64, first=0):
            rows = [f'<reg name="{name}" bitsize="{64 if i else width}" regnum="{i or first}"/>'
                    for i, name in enumerate(names)]
            remote.packet.return_value = ('l<feature>' + ''.join(rows) + '</feature>').encode()
            return cpu.register_map(remote)

        for names in (canonical, legacy):
            self.assertEqual(resolve(names), expected)
        for change in (legacy + [canonical[0]], canonical + ["CNTKCTL"],
                       ["SCTLR_EL2", *legacy[1:]], ["SCTLR", "CNTKCTL_EL2", *legacy[2:]]):
            with self.subTest(names=change), self.assertRaises(ValueError):
                resolve(change)
        for options in (dict(width=32), dict(first=1), dict(first=4096)):
            with self.subTest(options=options), self.assertRaises(ValueError):
                resolve(legacy, **options)

    def test_register_identity(self):
        rows = [f'<reg name="{k}" bitsize="64" regnum="{i}"/>'
                for i, k in enumerate(cpu.contract()["registers"])]
        remote = Mock()
        for change in (rows[:-1], rows + rows[:1], [rows[0].replace('"0"', '"1"'), *rows[1:]],
                       [rows[0].replace('"64"', '"32"'), *rows[1:]]):
            remote.packet.return_value = ('l<feature>' + ''.join(change) + '</feature>').encode()
            with self.assertRaises(ValueError):
                cpu.register_map(remote)
        for reply in (b"", b"m", b"E00", b"l<feature>", b"mxxx"):
            remote.packet.return_value = reply
            with self.assertRaises(ValueError):
                cpu.register_map(remote)

    def test_register_width(self):
        remote = Mock(cpu_registers={"CNTKCTL_EL1": 83})
        remote.packet.return_value = b"0" * 16
        self.assertEqual(cpu.read(remote), {"CNTKCTL_EL1": 0})
        for reply in (b" " * 16, b"2418d530        ", b"00", b"0" * 17, b"g" * 16):
            remote.packet.return_value = reply
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                cpu.read(remote)

    def test_unknown_image(self):
        with self.assertRaisesRegex(ValueError, "unreviewed stock v3"):
            cpu.restrict(bytes(4096))
