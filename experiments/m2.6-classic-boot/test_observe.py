"""M2.6.3. Synthetic serial transcripts independent of the classifier constants."""

from itertools import permutations
import unittest

from observe import classify


STAGES = (
    b"ELF-loader started on CPU: ARM Ltd. Cortex-A53 r0p4",
    b"Bootstrapping kernel",
    b"Booting all finished, dropped to user space",
    b"main@main.c:2300 Starting CapDL Loader...",
    b"main@main.c:2302 \x1b[0m\x1b[32mCapDL Loader done, suspending...\x1b[0m",
)
READY = b"KUZELAN:M26:RUST:READY"
CONTROL = b"KUZELAN:M26:RUST:CONTROL"
OUTCOMES = ((READY, "ready"), (CONTROL, "missing-ready"))


def trace(*lines):
    return b"\n".join(lines) + b"\n"


class ClassicSerialTests(unittest.TestCase):
    def test_complete_boot(self):
        warning = b"Warning: Could not infer GIC interrupt target ID, assuming 0."
        for marker, expected in OUTCOMES:
            raw = trace(*STAGES[:2], warning, *STAGES[2:], marker)
            self.assertEqual(classify(raw.replace(b"\n", b"\r\n")), expected)
            lines = (*STAGES, marker)
            for order in permutations(lines):
                result = classify(trace(*order))
                self.assertEqual(result, expected if order == lines else "invalid", order)

    def test_exactly_one_of_each_stage(self):
        for marker, _ in OUTCOMES:
            lines = (*STAGES, marker)
            for i, line in enumerate(lines):
                for change in ((), (line, line), (b"x" + line,), (line + b"x",)):
                    raw = trace(*lines[:i], *change, *lines[i + 1:])
                    self.assertEqual(classify(raw), "invalid", raw)

    def test_no_partial_or_conflicting_trace(self):
        for marker, _ in OUTCOMES:
            raw = trace(*STAGES, marker)
            for end in range(len(raw)):
                self.assertEqual(classify(raw[:end]), "invalid", end)
            for extra in (READY, CONTROL, b"unexpected output", b""):
                self.assertEqual(classify(raw + trace(extra)), "invalid", extra)
            for bad in (READY, CONTROL, b"prefix " + READY, CONTROL + b" suffix",
                        b"KUZELAN:M2:RUST:READY", b"Assertion failed: free_slot_end",
                        b"seL4 root server abort()ed", b"Caught cap fault", b"PANIC"):
                self.assertEqual(classify(trace(*STAGES, bad, marker)), "invalid", bad)

    def test_output_limit(self):
        for marker, expected in OUTCOMES:
            raw = trace(*STAGES, marker)
            at_limit = b"\n" * (65536 - len(raw)) + raw
            self.assertEqual(classify(at_limit), expected)
            self.assertEqual(classify(b"\n" + at_limit), "invalid")


if __name__ == "__main__":
    unittest.main()
