"""M4.2 checks at the bounded service input, independent of VM observation."""

from hashlib import sha256
import json
from pathlib import Path
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CALLERS = HERE.parent / "m4.1-callers/run.py"
M41 = runpy.run_path(str(CALLERS))
M1 = M41["M1"] / "run.py"
command, require = M41["command"], M41["require"]
INGRESS = HERE / "ingress.rs"
CHECKS = HERE / "checks.rs"
PINS = {
    **M41["PINS"],
    INGRESS: "c5c818a0839d450d6b431e8601cdb0068f33837d15663f52e2c620691bed7203",
    CHECKS: "3500911c15481443a9f9d812c511a64a1c75eb1d8dd1b2e429075bc424988ecb",
}


def inputs():
    paths = [ROOT / "kuzelan", HERE / "run.py", HERE / "host.py", CALLERS, M1, *PINS,
             M1.parent / "src/demo.rs", M1.parent / "src/tests.rs"]
    return {str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest() for p in paths}


def verify(tools, source, *, altered=False):
    p = command(tools, source.parent, tools["BIN"] / "verus", "--crate-type", "lib",
                "--edition=2024", "--no-cheating", "--time-expanded", "--output-json",
                source, code=int(altered))
    data = json.loads(p.stdout)
    info = data["verus"]
    require(info["version"] == tools["VERUS"] and info["profile"] == "release", "wrong Verus")
    expected = {"ingress::" + name: True for name in M41["EXPECTED"]}
    expected["ingress::ingress"] = not altered
    summary = data["verification-results"]
    require(summary["is-verifying-entire-crate"] and not summary["encountered-vir-error"]
            and summary["success"] is (not altered) and summary["encountered-error"] is altered
            and summary["verified"] == len(expected) - int(altered)
            and summary["errors"] == int(altered), "incomplete ingress verification")
    rows = [f for m in data["times-ms"]["smt"]["smt-run-module-times"] for f in m["function-breakdown"]]
    require(len(rows) == len(expected) and {f["function"]: f["success"] for f in rows} == expected,
            "unexpected ingress proof functions")
    if altered:
        require("error: postcondition not satisfied" in p.stderr, "unexpected failure")
    return expected


def proof(tools, work):
    z3 = command(tools, work, tools["BIN"] / "z3", "--version").stdout.strip()
    require(z3.startswith("Z3 version 4.16.0 "), "wrong solver")
    verified = verify(tools, INGRESS)
    for included in M41["PINS"]:
        copy = work / included.relative_to(HERE.parent)
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes(included.read_bytes())
    altered = work / HERE.name / INGRESS.name
    altered.parent.mkdir()
    prefix, body = INGRESS.read_text().split("fn ingress(")
    controls = {}
    for name, old, new in [
        ("accept_suffix", "length != 2", "length < 2"),
        ("self_grant", "envelope, grant", "envelope, Some(Grant { tenant, key })"),
        ("deny_as_missing", "Outcome::Denied => 1", "Outcome::Denied => 2"),
    ]:
        require(body.count(old) == 1, f"missing control {name}")
        altered.write_text(prefix + "fn ingress(" + body.replace(old, new))
        verify(tools, altered, altered=True)
        controls[name] = "ingress::ingress"
    require(verify(tools, INGRESS) == verified, "ingress proof replay differs")
    print(f"Verus {tools['VERUS']}: {len(verified)} verified, zero errors. Rejected {list(controls)}.")
    return dict(verus=tools["VERUS"], z3=z3, functions=verified, controls=controls)


def run(full: bool) -> dict:
    before = inputs()
    for path, digest in PINS.items():
        require(before[str(path.relative_to(ROOT))] == digest, f"unreviewed input {path.name}")
    tools = runpy.run_path(str(M1))
    parent = ROOT / ".evidence/m4.2"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        work = Path(tmp)
        version = command(tools, work, "rustc", "--version").stdout.strip()
        require(version.startswith("rustc " + tools["RUST"] + " "), "unexpected Rust version")
        command(tools, work, "rustc", "--edition=2024", "--test", CHECKS, "-o", "tests")
        tests = command(tools, work, "./tests", "--test-threads=1").stdout
        for name in ("every_pair_matches_reference_table", "forged_claim_hides_presence",
                     "rejects_wrong_length_even_with_valid_prefix"):
            require(f"test {name} ... ok" in tests.splitlines(), f"missing ingress test {name}")
        print("Passed all 65,536 request pairs across 24 contexts, paired stores and length controls.")
        result = dict(sources=before, rustc=version, tests=tests)
        if full:
            result["proof"] = proof(tools, work)
    require(inputs() == before, "ingress sources changed during gate")
    return result
