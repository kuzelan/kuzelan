"""M2.2 and M2.3 checks with synthetic serial output and disposable processes."""

from itertools import permutations
from pathlib import Path
import sys
import tempfile
import unittest

from serial_observer import classify, observe, BootError


BOOT = (
    b"LDR|INFO: loader for seL4 starting",
    b"Bootstrapping kernel",
    b"Booting all finished, dropped to user space",
    b"MON|INFO: Microkit Monitor started!",
)
READY = b"KUZELAN:M2:RUST:READY"
CONTROL = b"KUZELAN:M2:RUST:CONTROL"


def trace(lines):
    return b"\n".join(lines) + b"\n"


class SerialTests(unittest.TestCase):
    def test_order_and_completeness(self):
        for marker, expected in ((READY, "ready"), (CONTROL, "missing-ready")):
            lines = (*BOOT, marker)
            noisy = b"\r\ninfo\n".join(lines) + b"\r\n"
            self.assertEqual(classify(noisy), expected)
            for order in permutations(lines):
                self.assertEqual(classify(trace(order)), expected if order == lines else "invalid", order)
            for i, line in enumerate(lines):
                for replacement in ((), (line, line), (b"x" + line,), (line + b"x",)):
                    malformed = lines[:i] + replacement + lines[i + 1:]
                    self.assertEqual(classify(trace(malformed)), "invalid", malformed)

    def test_task_line_must_be_exact_and_unique(self):
        for marker, other in ((READY, CONTROL), (CONTROL, READY)):
            for tail in (marker, marker + b"\r", marker[:-1] + b"\n",
                         trace((marker, other)), trace((marker, b"unexpected output"))):
                self.assertEqual(classify(trace(BOOT) + tail), "invalid", tail)


class ObserverTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cwd = Path(temp.name)

    def child(self, *steps):
        self.run_dir = Path(tempfile.mkdtemp(dir=self.cwd))
        code = "\n".join(("import sys, time", "send = sys.stdout.buffer.write", *steps, "time.sleep(4)"))
        command = [sys.executable, "-I", "-S", "-u", "-c", code]
        return observe(command, self.run_dir, timeout=0.75)["result"]

    def test_exact_limit_and_separate_logs(self):
        ready = trace((*BOOT, READY))
        padding = 65536 - len(ready) - 1
        script = f"send(b'x' * {padding} + b'\\n' + {ready!r})"
        self.assertEqual(self.child(script), "ready")
        self.assertEqual((self.run_dir / "serial.log").read_bytes(), b"x" * padding + b"\n" + ready)
        self.assertEqual((self.run_dir / "qemu.stderr").read_bytes(), b"")

    def test_stderr_cannot_supply_serial_evidence(self):
        ready = trace((*BOOT, READY))
        self.assertEqual(self.child(f"sys.stderr.buffer.write({ready!r})"), "invalid")
        self.assertEqual((self.run_dir / "serial.log").read_bytes(), b"")
        self.assertEqual((self.run_dir / "qemu.stderr").read_bytes(), ready)

    def test_control_and_delayed_conflict(self):
        self.assertEqual(self.child(f"send({trace((*BOOT, CONTROL))!r})"), "missing-ready")
        ready = f"send({trace((*BOOT, READY))!r})"
        self.assertEqual(self.child(ready, "time.sleep(0.1)", f"send({CONTROL!r} + b'\\n')"), "invalid")

    def test_marker_after_deadline(self):
        result = self.child(f"send({trace(BOOT)!r})", "time.sleep(2)", f"send({READY!r} + b'\\n')")
        self.assertEqual(result, "invalid")
        self.assertEqual((self.run_dir / "serial.log").read_bytes(), trace(BOOT))

    def test_failed_launch_or_early_exit(self):
        with self.assertRaises(BootError):
            observe([str(self.cwd / "absent")], self.cwd, timeout=1)
        for status in (0, 1):
            with self.subTest(status=status), self.assertRaises(BootError):
                self.child(f"send({trace((*BOOT, READY))!r})", f"sys.exit({status})")

    def test_shutdown_failure_invalidates_both_markers(self):
        for marker in (READY, CONTROL):
            for handler in ("lambda *_: sys.exit(17)", "signal.SIG_IGN"):
                with self.subTest(marker=marker, handler=handler), self.assertRaises(BootError):
                    self.child(f"import signal\nsignal.signal(signal.SIGTERM, {handler})\n"
                               f"sys.stdout.buffer.write({trace((*BOOT, marker))!r})")
                self.assertTrue((self.run_dir / "serial.log").read_bytes().endswith(marker + b"\n"))

    def test_stream_overflow(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream), self.assertRaises(BootError):
                self.child(f"sys.{stream}.buffer.write(b'x' * 65537)")


if __name__ == "__main__":
    unittest.main()
