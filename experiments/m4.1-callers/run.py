"""Check interleaved callers and verify the bounded M4.1 model."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M1 = HERE.parent / "m1-verified-read"
MODEL = HERE / "model.rs"
CORE = M1 / "src/core.rs"
PINS = {
    MODEL: "58cdbd01951664604da92e7442d3d3bbd9c69524f6c51815b663bf33e9512aca",
    CORE: "f76ef68f0e8fb3cbaad567984f0360365c994fb8db8ce1a94e9df523b260ac7b",
}
EXPECTED = {
    "read", "witnesses", "compare_reads", "open", "issue", "serve", "finish",
    "deliver", "restart", "history", "exchange", "reversed",
    "Context::clone", "Grant::clone", "Request::clone", "Outcome::eq", "Outcome::fmt",
    *(f"{kind}::{op}" for kind in ("Route", "Client", "Phase") for op in ("clone", "eq", "fmt")),
}


def require(condition, reason):
    if not condition:
        raise SystemExit(f"FAIL: {reason}")


def sources():
    paths = [ROOT / "kuzelan", HERE / "run.py", HERE / "trace.rs", MODEL,
             M1 / "run.py", CORE, CORE.with_name("tests.rs"), CORE.with_name("demo.rs")]
    return {str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest() for p in paths}


def expected_trace():
    # Independent fixture from M4.1 and the M1 policy table.
    cases = [("7 0 0", "0 0", "0", "Value(11)"),
             ("9 0 0", "1 0", "1", "Value(22)"),
             ("7 0 1", "0 2", "0", "Missing")]
    for order in (cases, reversed(cases)):
        for route, body, _, value in cases:
            yield f"send {route} {body}"
            yield f"relay_in {route} {body}"
            yield f"service_in {route} {body} {body}"
            yield f"service_out {route} {value}"
        for route, _, receiver, value in order:
            yield f"relay_out {route} {value}"
            yield f"receive {route} {receiver} {value}"


def command(tools, cwd, *args, code=0):
    p = subprocess.run(args, cwd=cwd, env=tools["ENV"], capture_output=True, text=True, timeout=90)
    require(p.returncode == code, f"{args[0]} exit {p.returncode}\n{p.stderr}\n{p.stdout[:1000]}")
    return p


def host(tools, work):
    version = command(tools, work, "rustc", "--version").stdout.strip()
    require(version.startswith("rustc " + tools["RUST"] + " "), "unexpected Rust version")
    build = ["rustc", "--edition=2024", HERE / "trace.rs"]
    command(tools, work, *build, "--test", "-o", "tests")
    tests = command(tools, work, "./tests", "--test-threads=1").stdout
    for test in ("wrong_destination_and_duplicate", "cancellation_and_restart",
                 "no_wrap_or_bad_slot", "claim_and_grant_are_independent_of_origin"):
        require(f"test controls::{test} ... ok" in tests.splitlines(), test)
    command(tools, work, *build, "-o", "trace")
    trace = command(tools, work, "./trace").stdout.splitlines()
    require(trace == list(expected_trace()), "M4.1 trace differs from the expected route or result")
    print("\n".join(line for line in trace if line.startswith("receive ")))
    return dict(rustc=version, tests=tests, trace=trace)


def verify(tools, path, failed=None):
    p = command(tools, path.parent, tools["BIN"] / "verus", "--crate-type", "lib",
                "--edition=2024", "--no-cheating", "--time-expanded", "--output-json",
                path, code=int(failed is not None))
    data = json.loads(p.stdout)
    info = data["verus"]
    require(info["version"] == tools["VERUS"] and info["profile"] == "release", "wrong Verus")
    summary = data["verification-results"]
    clean = failed is None
    require(summary["is-verifying-entire-crate"] and not summary["encountered-vir-error"]
            and summary["success"] is clean and summary["encountered-error"] is not clean
            and summary["verified"] == len(EXPECTED) - int(not clean)
            and summary["errors"] == int(not clean), "incomplete model verification")
    rows = [f for m in data["times-ms"]["smt"]["smt-run-module-times"] for f in m["function-breakdown"]]
    result = {f["function"]: f["success"] for f in rows}
    require(len(rows) == len(EXPECTED) and result == {
        "model::" + name: name != failed for name in EXPECTED}, "unexpected proof functions")
    if not clean:
        require("error: postcondition not satisfied" in p.stderr, "unexpected failure")
    return result


def proof(tools, work):
    z3 = command(tools, work, tools["BIN"] / "z3", "--version").stdout.strip()
    require(z3.startswith("Z3 version 4.16.0 "), "wrong solver")
    for path, pin in PINS.items():
        require(sha256(path.read_bytes()).hexdigest() == pin, f"unreviewed proof input {path.name}")
    result = verify(tools, MODEL)
    altered = work / HERE.name / MODEL.name
    altered.parent.mkdir()
    included = work / CORE.relative_to(HERE.parent)
    included.parent.mkdir(parents=True)
    included.write_bytes(CORE.read_bytes())
    controls = {}
    for name, function, old, new in [
        ("trust_claim", "serve", "Context { caller, grant }", "Context { caller: ingress.request.tenant, grant }"),
        ("ignore_port", "finish", "c.port != r.port", "false"),
        ("ignore_generation", "finish", "c.generation != r.generation", "false"),
        ("reuse_reply", "finish", "Phase::Completed", "Phase::Pending"),
    ]:
        source = MODEL.read_text()
        start = source.index(f"fn {function}(")
        end = source.index("\n}", start)
        body = source[start:end]
        require(body.count(old) == 1, f"missing control {name}")
        altered.write_text(source[:start] + body.replace(old, new) + source[end:])
        verify(tools, altered, failed=function)
        controls[name] = function
    require(verify(tools, MODEL) == result, "clean replay differs")
    print(f"Verus {tools['VERUS']}: {len(result)} verified, zero errors. Rejected {list(controls)}.")
    return dict(verus=tools["VERUS"], z3=z3, functions=result, controls=controls)


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m4.1", description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    action = parser.parse_args().action
    before = sources()
    tools = runpy.run_path(str(M1 / "run.py"))
    parent = ROOT / ".evidence/m4.1"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        record = dict(action=action, sources=before, **host(tools, Path(tmp)))
        if action == "all":
            record["proof"] = proof(tools, Path(tmp))
    require(before == sources(), "M4.1 sources changed during gate")
    path = Path(tempfile.mkdtemp(dir=parent)) / "callers.json"
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"PASS M4.1 {action}. Evidence: {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
