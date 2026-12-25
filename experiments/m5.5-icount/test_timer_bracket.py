"""Offline falsifiers for the conservative M5.5 timer bracket."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location(
    "m55_timer_bracket", Path(__file__).with_name("observe.py"))
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)
Mismatch = observer.Mismatch
timer_bracket = observer.timer_bracket


def event(pc, count, x0, x1, x2, x3, x7, x8, frequency=62_500_000):
    return ",".join(("event", "0", f"{pc:x}", str(count),
                     *(f"{x:x}" for x in (x0, x1, x2, x3, x7, x8,
                                           frequency))))


def valid_events():
    return [
        event(observer.B_SYSCALL, 10, 75, observer.REQUEST_TAG, 1, 0,
              observer.MAX_WORD, 0x55),
        event(observer.B_RETURN, 20, 0, observer.RESPONSE_TAG, 2, 22,
              observer.MAX_WORD, 0x55),
        event(observer.B_DONE, 25, 0, observer.RESPONSE_TAG, 2, 22,
              observer.MAX_WORD - 10, 2),
        event(observer.B_YIELD, 26, 0, observer.RESPONSE_TAG, 2, 22,
              observer.MAX_WORD - 10, 2),
        event(observer.B_AFTER_YIELD, 27, 0, observer.RESPONSE_TAG, 2, 22,
              observer.MAX_WORD - 10, 2),
    ]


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
        lines[3] = lines[3].rsplit(",", 1)[0] + ",1"
        with self.assertRaises(Mismatch):
            self.parse(lines)

    def test_rejects_idle_during_call(self):
        lines = valid_events()
        lines.insert(1, "idle,0,15")
        with self.assertRaises(Mismatch):
            self.parse(lines)


if __name__ == "__main__":
    unittest.main()
