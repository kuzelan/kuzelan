"""Synthetic checks for M5.2's delivered-message and callback observer."""

import copy
from hashlib import sha256
import runpy
import unittest
from unittest.mock import patch


observer = runpy.run_path(__file__.replace("test_observe.py", "observe.py"))
runner = runpy.run_path(__file__.replace("test_observe.py", "run.py"))
NONE = 2**64 - 1
REQUEST_TAG = 0x4b5001
RESPONSE_TAG = 0x4b6002
CHILDREN = {role: {"tcb": tcb} for role, tcb in
            (("A", 0x1000), ("B", 0x2000), ("service", 0x3000))}
NORMALIZED = {"extra_cap", "unwrapped_cap", "offered_unwrapped"}
MALFORMED = {"bad_label", "no_word", "two_words", "high_bits"}


def sample(case):
    """A complete synthetic A then B observation, with independent frame data."""
    raw_tag, word, grant, policy = observer["REQUESTS"][case]
    delivered = REQUEST_TAG if case in NORMALIZED else raw_tag
    words = [] if case == "no_word" else [word]
    if case == "two_words":
        words.append(0xfeed)
    status, value = (2, 11) if case in NORMALIZED else (0, 0)
    observed_word = NONE if case in {"bad_label", "no_word", "two_words"} else word
    denial = None
    if case in MALFORMED:
        denial = dict(sha256=observer["CALLBACK_SHA"],
                      pcs=observer["denial_path"](case), return_pc=0x200300,
                      tag=RESPONSE_TAG)
    return dict(
        authority_after_call={role: True for role in ("A", "B", "service", "monitor")},
        returns={role: CHILDREN[role]["tcb"] for role in ("A", "B")},
        client=[2, raw_tag, word, RESPONSE_TAG, status, value, NONE, NONE],
        peer=[2, 1, RESPONSE_TAG, 2, 22] + [NONE] * 11,
        ingress=[dict(channel=channel, tag=tag, words=payload, reply_to=role,
                      tcb=CHILDREN["service"]["tcb"],
                      link=[observer["PPTR_BASE"] + CHILDREN[role]["tcb"], 0, 0])
                 for channel, tag, payload, role in
                 ((3, delivered, words, "A"), (4, REQUEST_TAG, [1], "B"))],
        denial=denial,
        trace=[[3, delivered, observed_word, 0, grant, policy, status, value],
               [4, REQUEST_TAG, 1, 1, 1, 1, 2, 22]],
        offered_cptr=75 if case in {"extra_cap", "offered_unwrapped"} else 0)


class ObserverTests(unittest.TestCase):
    def test_15_cases_include_in_range_absent_grant(self):
        self.assertEqual(len(runner["CASES"]), 15)
        self.assertEqual(set(runner["CASES"]), set(observer["REQUESTS"]))
        self.assertEqual(observer["REQUESTS"]["absent_a2"],
                         (REQUEST_TAG, 512, NONE, 1))
        self.assertEqual(runner["SERVICE_CFG"]["absent_a2"], "grant_absent_a2")
        self.assertEqual(set(runner["SERVICE_CFG"]),
                         {"absent_a0", "absent_a2", "mismatch_a0", "mismatch_a2"})

    def test_denied_and_normalized_calls_with_peer_result(self):
        for case in runner["CASES"]:
            with self.subTest(case=case):
                verdict = observer["verify_case"](case, sample(case), CHILDREN)
                self.assertEqual(verdict == "DENIED", case not in NORMALIZED)
                reversed_order = sample(case)
                reversed_order["ingress"].reverse()
                reversed_order["trace"].reverse()
                self.assertEqual(observer["verify_case"](case, reversed_order, CHILDREN),
                                 verdict)

    def test_observer_rejects_altered_boundary_facts(self):
        changes = {
            "missing B return": lambda r: r["returns"].pop("B"),
            "wrong B value": lambda r: r["peer"].__setitem__(4, 11),
            "wrong reply target": lambda r: r["ingress"][0]["link"].__setitem__(0, 0),
            "wrong channel": lambda r: r["ingress"][0].__setitem__("channel", 4),
            "duplicate trace": lambda r: r["trace"][0].__setitem__(0, 4),
            "wrong delivered word": lambda r: r["ingress"][0]["words"].__setitem__(0, 1),
            "changed service grant": lambda r: r["trace"][0].__setitem__(4, 0),
            "disclosed absent value": lambda r: r["client"].__setitem__(5, 22),
            "missing authority check": lambda r: r["authority_after_call"].pop("monitor"),
        }
        for label, change in changes.items():
            with self.subTest(label=label):
                result = copy.deepcopy(sample("absent_a2"))
                change(result)
                with self.assertRaises(observer["Mismatch"]):
                    observer["verify_case"]("absent_a2", result, CHILDREN)

    def test_malformed_parser_and_offered_cap_controls(self):
        for case in MALFORMED:
            with self.subTest(case=case):
                result = sample(case)
                result["denial"]["pcs"].pop()
                with self.assertRaises(observer["Mismatch"]):
                    observer["verify_case"](case, result, CHILDREN)
        for case in ("extra_cap", "offered_unwrapped"):
            with self.subTest(case=case):
                result = sample(case)
                result["offered_cptr"] = 0
                with self.assertRaises(observer["Mismatch"]):
                    observer["verify_case"](case, result, CHILDREN)
                result = sample(case)
                result["ingress"][0]["tag"] |= 1 << 7
                with self.assertRaises(observer["Mismatch"]):
                    observer["verify_case"](case, result, CHILDREN)

    def test_compiled_path_lengths_and_step_guard(self):
        self.assertEqual({case: len(observer["denial_path"](case)) for case in MALFORMED},
                         {"bad_label": 36, "no_word": 36,
                          "two_words": 36, "high_bits": 42})
        with self.assertRaises(observer["Mismatch"]):
            observer["denial_path"]("absent_a2")

        class Remote:
            def __init__(self, pcs):
                self.pcs = pcs
                self.index = 0

            def read(self, address, length):
                self_test.assertEqual((address, length), (0x200054, 0x22c))
                return b"x" * length

            def stop(self, command):
                self_test.assertEqual(command, "s")
                self.index += 1

            def regs(self):
                registers = [0] * 34
                registers[0] = RESPONSE_TAG
                registers[30] = 0x200300
                registers[32] = self.pcs[self.index]
                return registers

        self_test = self
        case = "high_bits"
        path = observer["denial_path"](case)
        digest = sha256(b"x" * 0x22c).hexdigest()
        implementation = observer["step_denial"]
        with patch.dict(implementation.__globals__,
                        {"CALLBACK_SHA": digest,
                         "core_registers": lambda remote: remote.regs(),
                         "current": lambda remote: CHILDREN["service"]["tcb"]}):
            remote = Remote(path + [0x200300])
            trace = implementation(remote, remote.regs(), CHILDREN["service"]["tcb"], case)
            self.assertEqual(trace["pcs"], path)
            self.assertEqual(remote.index, 42)
            remote = Remote(path[:3] + [0x200900] + path[4:] + [0x200300])
            with self.assertRaises(observer["Mismatch"]):
                implementation(remote, remote.regs(), CHILDREN["service"]["tcb"], case)
            with patch.dict(implementation.__globals__, {"MAX_DENIAL_INSTRUCTIONS": 41}):
                remote = Remote(path + [0x200300])
                with self.assertRaises(observer["Mismatch"]):
                    implementation(remote, remote.regs(), CHILDREN["service"]["tcb"], case)


if __name__ == "__main__":
    unittest.main()
