"""Exercise the independent policy and reject altered observations offline."""

import copy
import unittest

import run as gate


class PolicyTests(unittest.TestCase):
    def test_installed_rights(self):
        address = 0x100000

        def alloc():
            nonlocal address
            address += 0x1000
            return address

        children = {}
        endpoint, fault_endpoint = alloc(), alloc()
        for role in ("A", "B", "service", "monitor"):
            monitor = role == "monitor"
            text = (0x200000, 0x201000, 0x202000) if monitor else (0x200000,)
            writable = [0xffffffd000, 0xfffffff000]
            writable += ([0x203000, 0x204000, 0x205000] if monitor else
                         [0x201000, 0xffffffc000])
            if role == "service":
                writable.append(0x40000000)
            space = {str(va): {"pa": alloc(), "rights": ["read", "execute"]}
                     for va in text}
            space.update({str(va): {"pa": alloc(), "rights": ["read", "write"]}
                          for va in writable})
            vspace = {"type": "vspace", "pa": alloc(), "asid": len(children) + 1}
            child = dict(tcb=alloc(), root={"pa": alloc()}, leaf_root=None if monitor else
                         {"pa": alloc()}, vspace=vspace, space=space,
                         ipc_frame=space[str(0xfffffff000)]["pa"],
                         bound_notification=alloc() if not monitor else 0,
                         fpu_disabled=not monitor,
                         priority={"A": 2, "B": 1, "service": 3, "monitor": 255}[role],
                         period_ticks=625000, budget_ticks=62500)
            leaf = {}
            if not monitor:
                leaf["3"] = vspace
                leaf["4"] = {"type": "reply", "pa": alloc(), "rights": []}
                child["fault_cap"] = {"type": "endpoint", "pa": fault_endpoint,
                                      "badge": {"A": 1, "B": 2, "service": 3}[role],
                                      "rights": ["send", "grant_reply"]}
            if role in ("A", "B"):
                leaf["1"] = {"type": "notification", "pa": child["bound_notification"],
                             "badge": 0, "rights": ["receive"]}
                leaf["75"] = {"type": "endpoint", "pa": endpoint,
                              "badge": (1 << 63) | {"A": 3, "B": 4}[role],
                              "rights": ["send", "grant_reply"]}
            if role == "service":
                leaf["1"] = {"type": "endpoint", "pa": endpoint,
                             "badge": 0, "rights": ["receive"]}
            child["leaf"] = leaf
            children[role] = child
        children["monitor"]["leaf"] = {
            "1": {"type": "endpoint", "pa": fault_endpoint, "badge": 0,
                  "rights": ["receive"]},
            "2": {"type": "reply", "pa": alloc(), "rights": []},
            **{str(slot): {"type": "tcb", "pa": children[role]["tcb"]}
               for slot, role in ((10, "A"), (11, "B"), (12, "service"))},
        }
        baseline = dict(children=children, endpoint=endpoint,
                        store_frame=children["service"]["space"][str(0x40000000)]["pa"])
        gate.check_intended(baseline)
        self.assertNotIn("76", baseline["children"]["A"]["leaf"])
        self.assertEqual(baseline["children"]["A"]["leaf"]["75"]["badge"],
                         (1 << 63) | 3)
        mutations = (
            lambda s: s["children"]["A"]["leaf"]["75"].update(badge=(1 << 63) | 4),
            lambda s: s["children"]["A"]["leaf"]["75"]["rights"].append("grant"),
            lambda s: s["children"]["A"]["space"].update({str(0x40000000):
                {"pa": s["store_frame"], "rights": ["read", "write"]}}),
            lambda s: s["children"]["service"]["space"][str(0x40000000)].update(
                rights=["read"]),
            lambda s: s["children"]["A"]["leaf"].update({"76":
                {"type": "endpoint", "pa": endpoint, "badge": 3,
                 "rights": ["send"]}}),
            lambda s: s["children"]["A"].update(fpu_disabled=False),
        )
        for mutate in mutations:
            bad = copy.deepcopy(baseline)
            mutate(bad)
            with self.assertRaises(ValueError):
                gate.check_intended(bad)

    def test_switches(self):
        trace = [dict(role=role, pc=pc, cpu=gate.EXPECTED.copy(),
                      installed_unchanged=dict.fromkeys(gate.SWITCH_ROLES, True))
                 for role, pc in gate.STOPS]
        gate.check_switches(trace)
        for ordinal, stop in enumerate(trace):
            with self.subTest(ordinal=ordinal):
                for key in gate.EXPECTED:
                    bad = copy.deepcopy(trace)
                    del bad[ordinal]["cpu"][key]
                    with self.assertRaises(ValueError):
                        gate.check_switches(bad)
                bad = copy.deepcopy(trace)
                bad[ordinal]["cpu"]["CNTKCTL_EL1"] = 1
                with self.assertRaises(ValueError):
                    gate.check_switches(bad)
                for role in gate.SWITCH_ROLES:
                    bad = copy.deepcopy(trace)
                    del bad[ordinal]["installed_unchanged"][role]
                    with self.assertRaises(ValueError):
                        gate.check_switches(bad)
                    bad[ordinal]["installed_unchanged"][role] = False
                    with self.assertRaises(ValueError):
                        gate.check_switches(bad)
                with self.assertRaises(ValueError):
                    gate.check_switches(trace[:ordinal] + trace[ordinal+1:])

    def test_sampled_tcb_slot_set(self):
        for role in gate.SWITCH_ROLES:
            with self.subTest(role=role):
                expected = {0, 1, 2} if role == "monitor" else {0, 1, 2, 3}
                gate.check_tcb_slots(dict.fromkeys(expected, object()), role)
                for changed in (expected | {4}, expected - {0}, expected | {5}):
                    with self.assertRaises(ValueError):
                        gate.check_tcb_slots(dict.fromkeys(changed, object()), role)

    def test_coverage(self):
        cases = list(gate.cases())
        for role in ("A", "B", "service"):
            group = {case for name, case in cases if name == role}
            self.assertTrue(set(gate.trial_policy.SYNDROMES) <= group)
            self.assertTrue({"private", "write", "execute", "unmapped", "halt",
                             "empty", "fp"} <= group)
            if role != "service":
                self.assertTrue({"store_read", "store_write", "signal",
                                 "other", "mint"} <= group)
        self.assertEqual(len(cases), len(set(cases)))

    def test_denials(self):
        for case, esr in gate.trial_policy.SYNDROMES.items():
            self.assertEqual(gate.fault(case), ((esr << 32) | 8, 0))
        self.assertEqual(gate.fault("store_read"),
                         ((0x93ca8005 << 32) | 6, 0x40000000))
        self.assertEqual(gate.fault("store_write"),
                         ((0x93ca8045 << 32) | 6, 0x40000000))
        self.assertNotEqual(gate.fault("store_read"), gate.fault("store_write"))
        with self.assertRaises(KeyError):
            gate.fault("unknown-case")


if __name__ == "__main__":
    unittest.main()
