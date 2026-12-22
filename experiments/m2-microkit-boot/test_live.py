"""Exercise the developer console independently of the quiet M2 acceptance traces."""

import os
from pathlib import Path
import select
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


STAGES = (
    b"LDR|INFO: loader for seL4 starting",
    b"Bootstrapping kernel",
    b"Booting all finished, dropped to user space",
    b"MON|INFO: Microkit Monitor started!",
    b"KUZELAN OS",
)
BEAT = b"KUZELAN:M2:RUST:HEARTBEAT "


class LiveTests(unittest.TestCase):
    def test_live_guest_and_interrupt(self):
        trace = bytearray()
        first = None
        interrupted = False
        deadline = time.monotonic() + 25
        # The optional separator must not become the action in a PASS verdict.
        with subprocess.Popen(["./kuzelan", "m2", "--", "run"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE) as child:
            try:
                while True:
                    remaining = max(0, deadline - time.monotonic())
                    if not remaining or not select.select([child.stdout], [], [], remaining)[0]:
                        self.fail(f"console or shutdown timed out: {trace[-500:]!r}")
                    chunk = os.read(child.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    trace.extend(chunk)
                    self.assertLessEqual(len(trace), 65536)
                    if interrupted or b"\n" not in chunk:
                        continue
                    lines = trace.rpartition(b"\n")[0].splitlines()
                    events = [line for line in lines if line in STAGES or line.startswith(b"KUZELAN:M2:")]
                    if not events or not events[-1].startswith(BEAT):
                        continue
                    count = len(events) - len(STAGES)
                    beats = [BEAT + str(n).encode() for n in range(1, count + 1)]
                    self.assertEqual(events, [*STAGES, *beats])
                    now = time.monotonic()
                    if first is None:
                        first = now
                    if count >= 6 and now - first >= 5:
                        child.send_signal(signal.SIGINT)
                        interrupted = True
                        deadline = now + 4
                self.assertEqual(child.wait(timeout=2), 0, trace[-500:])
                self.assertTrue(interrupted, trace[-500:])
                self.assertNotIn(b"PASS ", trace)
            finally:
                if child.poll() is None:
                    child.send_signal(signal.SIGINT)
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()

    def test_emulator_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            emulator = Path(tmp) / "qemu-system-aarch64"
            real = shlex.quote(shutil.which(emulator.name))
            emulator.write_text(f'#!/bin/sh\nif [ "$1" = --version ]; then exec {real} "$@"; fi\n'
                                'echo "synthetic emulator failure" >&2\nexit 17\n')
            emulator.chmod(0o700)
            result = subprocess.run(["./kuzelan", "m2", "run"], timeout=15, capture_output=True,
                                    env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"]})
            self.assertIn(b"synthetic emulator failure", result.stderr)
            self.assertIn(b"unexpected QEMU exit 17", result.stderr)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"PASS ", result.stdout)


if __name__ == "__main__":
    unittest.main()
