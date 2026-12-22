"""Bind observed boot facts and decoded calls to complete, named Verus checks."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

import guest_abi as policy
from probe import require

HOLE = "seq![] /* EMBEDDED_CALLS */"


def bind_boot(boot):
    """Cross-check the proof's initial projection against the pre-instruction stop."""
    slots = policy.original(boot)
    root = boot["threads"]["initialiser"]
    require(root["pc"] == policy.ROOT and root["state"] == 1 and root["priority"] == 255
            and root["max_priority"] == 255 and root["sc_period_ticks"] == 0
            and root["sc"] == slots[14]["pa"] and root["budget_ticks"] > 0
            and root["domain"] == root["affinity"] == 0 and root["ipc_buffer"] == 0x405000,
            "initialiser scheduling or entry")
    pages = boot["spaces"]["initialiser"]["pages"]
    frames = set()
    for i, slot in enumerate((19, 20, 21, 22, 23, 10, 9)):
        va = policy.ROOT + i * 4096
        p = pages[va]
        rights = ["read", "write", "execute"] if i < 5 else ["read", "write"]
        require(p["rights"] == rights and p["cached"] is True and slots[slot]["pa"] == p["pa"]
                and slots[slot]["va"] == va and slots[slot]["asid"] == 1
                and p["pa"] not in frames and not policy.layout.BASE <= p["pa"] < policy.layout.BASE + (1 << policy.layout.BITS),
                "initialiser boot frame")
        frames.add(p["pa"])


def render(model, calls, *, count):
    def integer(value):
        require(type(value) is int and 0 <= value < 2**64, "invalid proof input")
        return f"{value}int"

    def vector(items):
        return "seq![" + ", ".join(map(integer, items)) + "]"

    require(model.count(HOLE) == 1 and len(calls) == count, "missing proof input")
    rows = [f"Call {{ service: {integer(f)}, op: {integer(op)}, "
            f"caps: {vector(k)}, args: {vector(a)} }}" for f, op, k, a in calls]
    return model.replace(HOLE, "seq![\n" + ",\n".join(rows) + "\n]")


def check_report(report, version, failed=None, *, expected):
    negative = failed is not None
    info = report["verus"]
    require(info["version"] == version and info["profile"] == "release", "wrong Verus")
    summary = report["verification-results"]
    require(summary["is-verifying-entire-crate"] and not summary["encountered-vir-error"]
            and summary["encountered-error"] is negative and summary["success"] is (not negative)
            and summary["verified"] == len(expected) - int(negative)
            and summary["errors"] == int(negative), "incomplete initialiser proof")
    rows = [f for m in report["times-ms"]["smt"]["smt-run-module-times"]
            for f in m["function-breakdown"]]
    results = {f["function"]: f["success"] for f in rows}
    require((not negative or failed in expected) and len(rows) == len(expected)
            and results == {name: name != failed for name in expected},
        "unexpected proof functions")
    return results


def verify(tools, source, *, expected, pin=None, failed_assertion=None, failed=None):
    # Only expected failures use deliberately altered inputs. They must still
    # reach Verus and fail at the specified assertion or postcondition.
    negative = failed is not None or failed_assertion is not None
    if negative:
        require(pin is None, "unexpected proof pin on negative control")
    else:
        require(sha256(source.encode()).hexdigest() == pin, "unreviewed proof source")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "init.rs"
        path.write_text(source)
        p = subprocess.run([tools["BIN"] / "verus", "--crate-type", "lib", "--edition=2024",
                            "--no-cheating", "--time-expanded", "--output-json", path],
                           env=tools["ENV"], cwd=tmp, capture_output=True, text=True, timeout=90)
        require(path.read_text() == source, "proof source changed")
    require(p.returncode == int(negative), f"unexpected verification exit {p.returncode}: {p.stderr}")
    report = json.loads(p.stdout)
    if failed_assertion:
        # Verus reports a false compute_only expression before the SMT summary.
        require(p.stderr.count("error: expression simplifies to false") == 1
                and failed_assertion + " by(compute_only);" in p.stderr
                and "aborting due to 1 previous error" in p.stderr
                and report["verification-results"]["success"] is False, f"wrong plan failure for {failed_assertion}: {p.stderr}")
        return
    if failed:
        require("error: postcondition not satisfied" in p.stderr
                and "proof fn " + failed in p.stderr, f"wrong {failed} failure: {p.stderr}")
    return check_report(report, tools["VERUS"], "init::" + failed if failed else None, expected=expected)
