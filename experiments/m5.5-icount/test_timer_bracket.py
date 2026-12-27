"""Offline falsifiers for the conservative M5.5 timer bracket."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "m55_timer_bracket", Path(__file__).with_name("observe.py"))
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)
Mismatch = observer.Mismatch
timer_bracket = observer.timer_bracket


def event(pc, count, x0, x1, x2, x3, x7, x8, frequency=62_500_000,
          a_branches=5, b_return_marker=False):
    return ",".join(("event", "0", f"{pc:x}", str(count),
                     *(f"{x:x}" for x in (x0, x1, x2, x3, x7, x8,
                                           frequency)), str(a_branches),
                     str(int(b_return_marker))))


def valid_events():
    return [
        event(observer.B_SYSCALL, 10, 75, observer.REQUEST_TAG, 1, 0,
              observer.MAX_WORD, 0x55),
        event(observer.B_RETURN, 20, 0, observer.RESPONSE_TAG, 2, 22,
              observer.MAX_WORD, 0x55, b_return_marker=True),
        event(observer.B_DONE, 25, 0, observer.RESPONSE_TAG, 2, 22,
              observer.MAX_WORD - 10, 2),
        event(observer.B_YIELD, 26, 0, observer.RESPONSE_TAG, 2, 22,
              observer.MAX_WORD - 10, 2),
        event(observer.B_AFTER_YIELD, 27, 0, observer.RESPONSE_TAG, 2, 22,
              observer.MAX_WORD - 10, 2),
    ]


class ObservationTests(unittest.TestCase):
    def observe(self, restored_branches):
        def capture(path, *_):
            if path.name in ("mapped", "stress_mapped"):
                raise Mismatch("forbidden installed store frame alias")
            return {"installed": {"store": "service"}}

        def trial(path, *_, **kwargs):
            count = {"stress": 1, "stress_restored": restored_branches}.get(path.name, 0)
            return dict(b_trace=[22], service_trace=[(4, 22)],
                        icount=dict(a_back_branches_during_call=count,
                                    competing_execution_observed=count > 0))

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(observer, "capture", capture), \
                patch.object(observer, "trial", trial):
            root = Path(tmp)
            (root / "build.json").write_text("{}")
            plugin = root / "plugin"
            plugin.touch()
            built = dict(timer_frequency=observer.EXPECTED_FREQ, qemu_sha256="fixture")
            return observer.observe(root, built, plugin)

    def test_reports_observation_without_milestone_decision(self):
        result = self.observe(1)
        self.assertEqual(result["status"], "LOCAL M5.5 TIMER BRACKETS AND STRESS SCHEDULING OBSERVED")
        self.assertFalse(result["baseline_competing_execution_observed"])
        self.assertTrue(result["stress_competing_execution_verified"])

    def test_rejects_missing_competition_on_restored_stress_image(self):
        with self.assertRaisesRegex(Mismatch, "no A spin instruction"):
            self.observe(0)


class TimerBracketTests(unittest.TestCase):
    def parse(self, lines):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plugin.log"
            path.write_text("\n".join(lines) + "\n")
            return observer.plugin_events(path, 0)

    def test_accepts_conservative_bound(self):
        result = timer_bracket(1_000_000, 3_000_000, 62_500_000)
        self.assertEqual(result["upper_bound_ticks"], 2_000_000)
        self.assertTrue(result["within_declared_limit"])

    def test_rejects_exceeded_limit(self):
        with self.assertRaises(Mismatch):
            timer_bracket(1_000_000, 6_000_001, 62_500_000)

    def test_rejects_wrap_or_regression(self):
        with self.assertRaises(Mismatch):
            timer_bracket(3_000_000, 2_000_000, 62_500_000)

    def test_rejects_counter_frequency_change(self):
        with self.assertRaises(Mismatch):
            timer_bracket(1_000_000, 2_000_000, 1_000_000_000)

    def test_accepts_ordered_call_and_yield(self):
        result = self.parse(valid_events())
        self.assertEqual(result["instruction_delta"], 10)
        self.assertEqual(result["counter_frequency"], 62_500_000)
        self.assertEqual(result["a_back_branches_during_call"], 0)
        with self.assertRaises(Mismatch):
            observer.require_competing_execution(result)

    def test_accepts_attributed_a_execution_inside_call(self):
        lines = valid_events()
        lines[1] = event(observer.B_RETURN, 20, 0, observer.RESPONSE_TAG, 2, 22,
                         observer.MAX_WORD, 0x55, a_branches=6,
                         b_return_marker=True)
        lines[2:] = [line.rsplit(",", 2)[0] + ",6,0" for line in lines[2:]]
        result = self.parse(lines)
        observer.require_competing_execution(result)
        self.assertEqual(result["a_back_branches_during_call"], 1)

    def test_rejects_unattributed_return(self):
        lines = valid_events()
        lines[1] = lines[1][:-1] + "0"
        with self.assertRaises(Mismatch):
            self.parse(lines)

    def test_rejects_regressed_a_count(self):
        lines = valid_events()
        lines[1] = event(observer.B_RETURN, 20, 0, observer.RESPONSE_TAG, 2, 22,
                         observer.MAX_WORD, 0x55, a_branches=4,
                         b_return_marker=True)
        with self.assertRaises(Mismatch):
            self.parse(lines)

    def test_rejects_ambiguous_branch_attribution(self):
        samples = {role: dict(a_back_branch="00000000", b_return="00000000")
                   for role in ("A", "B", "service")}
        samples["A"]["a_back_branch"] = observer.A_LOOP_BYTES[4:].hex()
        samples["B"]["a_back_branch"] = observer.A_LOOP_BYTES[4:].hex()
        samples["B"]["b_return"] = observer.B_RETURN_BYTES.hex()
        with self.assertRaises(Mismatch):
            observer.check_instruction_attribution(samples)

    def test_rejects_yield_before_return(self):
        lines = valid_events()
        lines[1], lines[3] = lines[3], lines[1]
        with self.assertRaises(Mismatch):
            self.parse(lines)

    def test_rejects_duplicate_yield(self):
        lines = valid_events()
        lines.insert(4, lines[3])
        with self.assertRaises(Mismatch):
            self.parse(lines)

    def test_rejects_frequency_change(self):
        lines = valid_events()
        parts = lines[3].split(",")
        parts[10] = "1"
        lines[3] = ",".join(parts)
        with self.assertRaises(Mismatch):
            self.parse(lines)

    def test_rejects_idle_during_call(self):
        lines = valid_events()
        lines.insert(1, "idle,0,15")
        with self.assertRaises(Mismatch):
            self.parse(lines)


if __name__ == "__main__":
    unittest.main()
