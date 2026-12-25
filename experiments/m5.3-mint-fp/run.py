"""Check M5.3 CNode reachability, a direct Mint attempt and SIMD traps."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
import tempfile

from mint_fp import (HERE, ROOT, CNODE_MINT, m53, mint_attempt,
                     reachable, simd_fault)


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources():
    paths = (HERE / "run.py", HERE / "mint_fp.py",
             ROOT / "experiments/m5.3-direct/direct.py",
             ROOT / "experiments/m3-permissions/trial_policy.py")
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def inputs(directory):
    record, observed, m51 = m53.check_record(directory)
    matches = [p for p in (ROOT / ".evidence/m40-build").glob("*/manifest.json")
               if sha(p) == record["m40"]["manifest"]]
    m53.require(len(matches) == 1, "matching M4.0 record missing or ambiguous")
    labels = matches[0].parent / "restricted/invocations_all.json"
    m53.require(json.loads(labels.read_text())["CNodeMint"] == CNODE_MINT,
                "pinned CNode Mint label differs")
    m53.require((directory / "clean/loader.img").read_bytes()
                == (directory / "restored/loader.img").read_bytes(),
                "M5.1 restored loader differs")
    return record, observed, m51, sha(labels)


def negative_controls(snapshot):
    extra = deepcopy(snapshot)
    extra["children"]["A"]["leaf"][76] = {"type": "cnode"}
    wrong_badge = deepcopy(snapshot)
    wrong_badge["children"]["A"]["leaf"][75]["badge"] = (1 << 63) | 4
    controls = {}
    for name, changed in (("A_CNode_cap", extra), ("A_B_badge", wrong_badge)):
        try:
            reachable(changed)
        except m53.Mismatch as exc:
            controls[name] = str(exc)
        else:
            raise m53.Mismatch(f"{name}: changed authority accepted")
    return controls


def run(directory):
    before = sources()
    prior_sources = m53.sources()
    record, observed, m51, invocation_sha = inputs(directory)
    baseline = observed["clean"]["installed"]
    live = m53.trace_image(directory / "clean", record["m40"]["qemu"],
                           baseline, m51["PRIORITIES"])
    m53.require(json.loads(json.dumps(live["installed"])) == baseline,
                "M5.1 installed authority differs")
    graph = reachable(live["installed"])
    controls = negative_controls(live["installed"])
    reader = runpy.run_path(str(ROOT / "experiments/m5.1-read/read_observe.py"))
    restored = {}

    def restore(name):
        history = reader["history"](directory / "restored", record["m40"]["qemu"],
                                    live["installed"], m51["PRIORITIES"])
        m53.require(json.loads(json.dumps(history)) == observed["history"],
                    f"{name}: clean A0/B0/A2 restoration differs")
        restored[name] = sha256(json.dumps(history, sort_keys=True).encode()).hexdigest()

    mint = mint_attempt(directory / "clean", record["m40"]["qemu"],
                        baseline, m51["PRIORITIES"])
    restore("mint")
    simd = {}
    for role in ("A", "B"):
        simd[role] = simd_fault(directory / "clean", record["m40"]["qemu"],
                               baseline, m51["PRIORITIES"], role)
        restore(f"simd_{role}")
    again, again_observed, _, again_sha = inputs(directory)
    m53.require(again == record and again_observed == observed
                and again_sha == invocation_sha and sources() == before
                and m53.sources() == prior_sources,
                "M5.3 Mint/FP input changed during live trial")
    evidence = ROOT / ".evidence/m53-mint-fp"
    evidence.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(dir=evidence)) / "result.json"
    payload = dict(sources={**prior_sources, **before},
                   m51_record=sha(directory / "record.json"),
                   m51_observe=sha(directory / "observe.json"),
                   invocations=invocation_sha, kernel=record["kernel"],
                   loader=record["artifacts"]["clean"]["loader.img"],
                   reachable=graph, negative_controls=controls,
                   mint=mint, simd=simd, restorations=restored,
                   status="LOCAL MINT LOOKUP AND TWO SIMD TRAPS; M5.3 ACCEPTANCE OPEN")
    output.write_text(json.dumps(payload, indent=2) + "\n")
    print("PASS M5.3 direct Mint lookup and A/B SIMD traps; acceptance OPEN")
    print("Mint boundary", hex(mint["first_branch"]), "destination installed", mint["destination_installed"])
    print("SIMD faults", {role: hex(result["fault_word"]) for role, result in simd.items()})
    print("M5.3 Mint/FP evidence", output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--record", required=True, type=Path)
    args = parser.parse_args()
    directory = args.record.resolve()
    if args.action == "check":
        inputs(directory)
        print("PASS M5.3 Mint/FP source and image pins; live trial not run")
    else:
        run(directory)


if __name__ == "__main__":
    try:
        main()
    except (m53.Mismatch, OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"FAIL M5.3 Mint/FP: {exc}")
