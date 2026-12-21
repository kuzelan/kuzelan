"""Bounded UART observation. The build variant is deliberately unknown here."""

import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

LIMIT = 65536
STAGES = (
    b"LDR|INFO: loader for seL4 starting",
    b"Bootstrapping kernel",
    b"Booting all finished, dropped to user space",
    b"MON|INFO: Microkit Monitor started!",
)
READY = b"KUZELAN:M2:RUST:READY"
CONTROL = b"KUZELAN:M2:RUST:CONTROL"


class BootError(RuntimeError):
    """A harness or process failure cannot satisfy the negative control."""


def classify(raw: bytes) -> str:
    if len(raw) > LIMIT or not raw.endswith(b"\n"):
        return "invalid"
    lines = raw.replace(b"\r\n", b"\n").split(b"\n")[:-1]
    events = tuple(line for line in lines if line in STAGES or b"KUZELAN:M2:" in line)
    if events == (*STAGES, READY) and lines[-1] == READY:
        return "ready"
    if events == (*STAGES, CONTROL) and lines[-1] == CONTROL:
        return "missing-ready"
    return "invalid"


def observe(command: list[str], cwd: Path, timeout: float = 5.0) -> dict:
    """Observe the entire window, including output after the first marker."""
    serial, diagnostics = bytearray(), bytearray()
    start = time.monotonic()
    deadline = start + timeout
    marker_ms = None
    try:
        process = subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        raise BootError(f"launch failed: {exc}") from exc

    stopped = False
    with process, selectors.DefaultSelector() as poll:
        try:
            poll.register(process.stdout, selectors.EVENT_READ, serial)
            poll.register(process.stderr, selectors.EVENT_READ, diagnostics)
            while (remaining := deadline - time.monotonic()) > 0:
                for key, _ in poll.select(remaining):
                    data = os.read(key.fd, 4096)
                    now = time.monotonic()
                    if not data:
                        raise BootError(f"early EOF, emulator status {process.poll()}")
                    if now >= deadline:
                        raise BootError("data arrived at or after the observation deadline")
                    if len(key.data) + len(data) > LIMIT:
                        raise BootError("output limit exceeded")
                    key.data.extend(data)
                    if marker_ms is None and key.data is serial and b"KUZELAN:M2:" in serial:
                        if serial.endswith(b"\n"):
                            marker_ms = round((now - start) * 1000, 3)
            if process.poll() is not None:
                raise BootError(f"early emulator exit {process.returncode}")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=1)
                    stopped = process.returncode in (0, -signal.SIGTERM)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            (cwd / "serial.log").write_bytes(serial)
            (cwd / "qemu.stderr").write_bytes(diagnostics)

    if not stopped:
        raise BootError(f"unexpected emulator shutdown {process.returncode}")

    return {"result": classify(bytes(serial)), "marker_ms": marker_ms, "window_s": timeout,
            "stopped_by_harness": True, "qemu_exit": process.returncode}

if __name__ == "__main__":
    # This process always requires READY. It has no control-mode switch.
    try:
        result = observe(sys.argv[1:], Path.cwd())
    except BootError as exc:
        sys.exit(f"boot failed: {exc}")
    print(json.dumps(result))
    sys.exit({"ready": 0, "missing-ready": 2, "invalid": 1}[result["result"]])
