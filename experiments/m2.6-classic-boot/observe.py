"""Classify one bounded UART recording without knowing the intended variant."""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "m2-microkit-boot"))
from serial_observer import BootError, LIMIT, observe

STAGES = (
    b"ELF-loader started on CPU: ARM Ltd. Cortex-A53 r0p4",
    b"Bootstrapping kernel",
    b"Booting all finished, dropped to user space",
    b"main@main.c:2300 Starting CapDL Loader...",
    b"main@main.c:2302 \x1b[0m\x1b[32mCapDL Loader done, suspending...\x1b[0m",
)
READY = b"KUZELAN:M26:RUST:READY"
CONTROL = b"KUZELAN:M26:RUST:CONTROL"


def classify(raw: bytes) -> str:
    if len(raw) > LIMIT or not raw.endswith(b"\n"):
        return "invalid"
    lines = raw.replace(b"\r\n", b"\n").split(b"\n")[:-1]
    if any(word in raw.lower() for word in (b"fault", b"error", b"abort", b"fail", b"halt", b"panic")):
        return "invalid"
    events = tuple(line for line in lines if line in STAGES or b"KUZELAN:" in line or b"CapDL" in line)
    if events == (*STAGES, READY) and lines[-1] == READY:
        return "ready"
    if events == (*STAGES, CONTROL) and lines[-1] == CONTROL:
        return "missing-ready"
    return "invalid"


if __name__ == "__main__":
    out = Path(sys.argv[1])
    try:
        record = observe(sys.argv[2:], out)
    except BootError as exc:
        sys.exit(f"boot failed: {exc}")
    # Reuse only M2's bounded process handling. Its marker and verdict are M2-specific.
    result = classify((out / "serial.log").read_bytes())
    del record["marker_ms"]
    print(json.dumps(dict(record, result=result)))
    sys.exit({"ready": 0, "missing-ready": 2, "invalid": 1}[result])
