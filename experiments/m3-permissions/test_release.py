"""No guest modifications. Challenge the independent v2 gate with changed records."""

from copy import deepcopy
from pathlib import Path
import unittest

from probe import require
from release_build import plan
from release_policy import (check_calls, contract, decode_calls, original, profile, verify)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.raw = Path(__file__).with_name("contract-v2.json").read_bytes()
        self.policy = contract(self.raw)
        self.calls = decode_calls(plan())

    def test_independent_plan(self):
        check_calls(self.policy, self.calls)
        for i in range(len(self.calls)):
            with self.subTest(i=i), self.assertRaises(ValueError):
                changed = self.calls.copy()
                changed[i] = (0, 0, [], [])
                check_calls(self.policy, changed)

    def test_changed_grant(self):
        self.calls[22][3][-1] = 3
        with self.assertRaisesRegex(ValueError, "slot grants"):
            check_calls(self.policy, self.calls)

    def test_reject_truncation_padding_and_unlisted_fields(self):
        blob = plan()
        for damaged in (blob[:-1], blob[:-1] + b"x", blob[:40] + b"x" + blob[41:]):
            with self.assertRaises(ValueError):
                decode_calls(damaged)

    def test_profile_and_policy_pins(self):
        with self.assertRaisesRegex(ValueError, "contract"):
            contract(self.raw.replace(b"receive", b"send"))
        for flag in ("DEBUG_BUILD", "HARDWARE_DEBUG_API", "PRINTING"):
            with self.assertRaisesRegex(ValueError, flag):
                profile(f"#define CONFIG_{flag} 1".encode())


def challenge(policy, spec, live):
    def check(stop, reason, change):
        altered = deepcopy(live)
        change(altered[stop])
        try:
            verify(policy, spec, altered)
        except ValueError as error:
            require(reason in str(error), f"wrong rejection for {reason}: {error}")
        else:
            raise ValueError(f"missed release mutation: {reason}")

    def slots(s, role):
        return s["cnodes"][s["threads"][role]["slots"][0]["pa"]]["slots"]

    def pages(s, role):
        return s["spaces"][role]["pages"]

    check("trace", "missing setup calls", lambda trace: trace.pop())
    for stop in ("entry", "wait"):
        check(stop, "task authority", lambda s: slots(s, "task").update({3: original(s)[256]}))
        check(stop, "task authority", lambda s: slots(s, "task")[1]["rights"].append("send"))
        check(stop, "task state or binding", lambda s: s["threads"]["task"].update(notification=1))
        check(stop, "setup still has authority",
              lambda s: slots(s, "initialiser").update({63: original(s)[2]}))
        check(stop, "shared physical frame",
              lambda s: pages(s, "initialiser").update({0x403000: pages(s, "task")[0x200000]}))
        check(stop, "initialiser page", lambda s: pages(s, "initialiser")[0x400000]["rights"].append("write"))
        check(stop, "unexpected syscall dispatcher", lambda s: s.update(dispatcher=""))
        check(stop, "retired boot table", lambda s: original(s)[51].update(free_index=4000))
    check("wait", "task page contents",
          lambda s: pages(s, "task")[0x201000].update(sha256=spec["hashes"][4]))
    verify(policy, spec, live)
