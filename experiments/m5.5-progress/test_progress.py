"""Offline missing-sample and bound controls for the progress verdict."""

import unittest

from progress import (BOUNDED_STOPS, BOUNDED_TICKS, B_ISSUE, MAX_STOPS_AFTER_B_ISSUE,
                      PERIOD_TICKS, REQUEST_TAG, RESPONSE_TAG, sampled_period_verdicts,
                      validate, validate_b_issue_step, validate_bounded)
from variant import source_hashes


def fixture():
    names = ("A0_return", "A_spin", "B_issue", "B_service", "B_return", "A2_issue", "A2_return")
    events = {name: {"time_ticks": 1000 + 100 * i} for i, name in enumerate(names)}
    events["B_issue"].update(a_refill_due=2000, a_refill_amount=62500,
                             a_state=0x80602bcd51, a2_marker=2**64 - 1,
                             issue_registers=[75, REQUEST_TAG, 1])
    events["B_service"].update(channel=4, request=[REQUEST_TAG, 1], reply_to_B=True)
    events["B_return"].update(reply=[RESPONSE_TAG, 2, 22], stops_from_issue=2)
    events["A2_return"].update(reply=[RESPONSE_TAG, 1, 0])
    return events


class ProgressVerdict(unittest.TestCase):
    def test_success(self):
        self.assertEqual(validate(fixture()), 200)

    def test_missing_sample_is_failure(self):
        events = fixture()
        del events["B_issue"]
        with self.assertRaisesRegex(ValueError, "missing progress sample"):
            validate(events)

    def test_no_depletion_is_failure(self):
        events = fixture()
        events["B_issue"]["a_refill_due"] = events["B_issue"]["time_ticks"]
        with self.assertRaisesRegex(ValueError, "A budget not depleted"):
            validate(events)

    def test_pinned_thread_state_type(self):
        events = fixture()
        events["B_warmup_return"] = {"time_ticks": 1150}
        for raw_state in (0x80602bcd50, 0x80602bcd55):
            with self.subTest(raw_state=raw_state):
                events["B_issue"]["a_state"] = raw_state
                for verdict in (validate, validate_bounded):
                    with self.assertRaisesRegex(ValueError, "A TCB not Running"):
                        verdict(events)

    def test_no_receipt_is_failure(self):
        events = fixture()
        events["B_return"]["reply"] = [RESPONSE_TAG, 0, 0]
        with self.assertRaisesRegex(ValueError, "B0 receipt missing"):
            validate(events)

    def test_virtual_time_and_schedule_bounds(self):
        events = fixture()
        events["B_return"]["time_ticks"] = events["B_issue"]["time_ticks"] + PERIOD_TICKS + 1
        events["A2_issue"]["time_ticks"] = events["B_return"]["time_ticks"] + 1
        events["A2_return"]["time_ticks"] = events["A2_issue"]["time_ticks"] + 1
        with self.assertRaisesRegex(ValueError, "virtual-time bound exceeded"):
            validate(events)
        events = fixture()
        events["B_return"]["stops_from_issue"] = MAX_STOPS_AFTER_B_ISSUE + 1
        with self.assertRaisesRegex(ValueError, "scheduling stop bound exceeded"):
            validate(events)

    def test_a2_before_b_receipt_is_causal_failure(self):
        events = fixture()
        events["B_issue"]["a2_marker"] = 1
        events["A2_issue"]["time_ticks"] = 1400
        events["B_return"]["time_ticks"] = 1500
        events["A2_return"]["time_ticks"] = 1600
        order = ("A0_return", "A_spin", "B_issue", "B_service",
                 "A2_issue", "B_return", "A2_return")
        events = {name: events[name] for name in order}
        with self.assertRaisesRegex(ValueError, "A2 issued before B0 receipt"):
            validate(events)

    def test_a2_marker_means_request_started(self):
        events = fixture()
        events["B_issue"]["a2_marker"] = 1
        with self.assertRaisesRegex(ValueError, "A2 request started before B0 issue"):
            validate(events)

    def test_step_reaches_same_b_syscall_registers(self):
        before = [0] * 34
        before[0:3] = [75, REQUEST_TAG, 1]
        before[7] = 2**64 - 1
        before[32] = B_ISSUE
        after = before.copy()
        after[32] += 4
        validate_b_issue_step(tuple(before), tuple(after))
        wrong_pc = after.copy()
        wrong_pc[32] += 4
        with self.assertRaisesRegex(ValueError, "post-step PC not at syscall"):
            validate_b_issue_step(tuple(before), tuple(wrong_pc))
        for register in (0, 1, 2, 7):
            with self.subTest(register=register):
                changed = after.copy()
                changed[register] ^= 1
                with self.assertRaisesRegex(ValueError, "issue registers changed"):
                    validate_b_issue_step(tuple(before), tuple(changed))

    def test_separate_bounded_progress(self):
        events = fixture()
        events["B_warmup_return"] = {"time_ticks": 1150}
        events["B_issue"]["a2_marker"] = 1
        events["B_return"]["stops_from_issue"] = 8
        self.assertEqual(validate_bounded(events), 200)
        events["B_return"]["stops_from_issue"] = BOUNDED_STOPS + 1
        with self.assertRaisesRegex(ValueError, "bounded scheduling stop count exceeded"):
            validate_bounded(events)

    def test_bounded_missing_reply_and_time(self):
        events = fixture()
        events["B_warmup_return"] = {"time_ticks": 1150}
        del events["B_service"]
        with self.assertRaisesRegex(ValueError, "missing bounded-progress sample"):
            validate_bounded(events)
        events = fixture()
        events["B_warmup_return"] = {"time_ticks": 1150}
        events["B_return"]["time_ticks"] = events["B_issue"]["time_ticks"] + BOUNDED_TICKS + 1
        events["A2_issue"]["time_ticks"] = events["B_return"]["time_ticks"] + 1
        events["A2_return"]["time_ticks"] = events["A2_issue"]["time_ticks"] + 1
        with self.assertRaisesRegex(ValueError, "sampled kernel-time bound exceeded"):
            validate_bounded(events)

    def test_stronger_sampled_bounds_remain_visible(self):
        self.assertEqual(sampled_period_verdicts(3_812_504), {
            "one": {"limit_ticks": 625_000, "threshold_met": False},
            "two": {"limit_ticks": 1_250_000, "threshold_met": False},
            "eight": {"limit_ticks": 5_000_000, "threshold_met": True},
        })

    def test_transitive_observer_sources_are_hashed(self):
        hashes = source_hashes()
        self.assertTrue({"experiments/m5.1-read/run.py",
                         "experiments/m5.0-layout/observe.py",
                         "experiments/m4.0-platform/run.py",
                         "experiments/m3-permissions/installed.py",
                         "tools/verification/qemu_remote.py"} <= hashes.keys())


if __name__ == "__main__":
    unittest.main()
