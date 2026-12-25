"""Repeat M5.3's direct store-access denials for B on the pinned M5.1 image."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
import tempfile

from direct import (ROOT, HERE, b_store_fault, cpu_switches, debug_halt_denied,
                    m53, notification_send_denied, processor_denied)


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources():
    return {str(path.relative_to(ROOT)): sha(path)
            for path in (HERE / "run.py", HERE / "direct.py",
                         ROOT / "experiments/m3-permissions/trial_image.py")}


def check(directory):
    record, observed, m51 = m53.check_record(directory)
    m53.require(sha(directory / "record.json") == observed["record_sha256"],
                "M5.1 observation input changed")
    m53.require(record["artifacts"]["clean"]["loader.img"]
                == record["artifacts"]["restored"]["loader.img"]
                and (directory / "clean/loader.img").read_bytes()
                == (directory / "restored/loader.img").read_bytes(),
                "M5.1 clean restoration differs")
    return record, observed, m51


def run(directory):
    before = sources()
    prior = m53.sources()
    record, observed, m51 = check(directory)
    baseline = observed["clean"]["installed"]
    live = m53.trace_image(directory / "clean", record["m40"]["qemu"],
                           baseline, m51["PRIORITIES"])
    m53.require(json.loads(json.dumps(live["installed"])) == baseline,
                "fresh installed authority differs from M5.1")
    extended_cpu = cpu_switches(directory / "clean", record["m40"]["qemu"],
                                baseline, m51["PRIORITIES"])
    reader = runpy.run_path(str(ROOT / "experiments/m5.1-read/read_observe.py"))
    faults = {}
    restorations = {}
    for case in ("store_read", "store_write"):
        faults[case] = b_store_fault(directory / "clean", record["m40"]["qemu"],
                                     baseline, m51["PRIORITIES"], case)
        restored = reader["history"](directory / "restored", record["m40"]["qemu"],
                                     live["installed"], m51["PRIORITIES"])
        m53.require(json.loads(json.dumps(restored)) == observed["history"],
                    f"B {case}: clean A0/B0/A2 restoration differs")
        restorations[case] = sha256(json.dumps(restored, sort_keys=True).encode()).hexdigest()
    signals = {}
    for role in ("A", "B"):
        signals[role] = notification_send_denied(
            directory / "clean", record["m40"]["qemu"],
            baseline, m51["PRIORITIES"], role)
        restored = reader["history"](directory / "restored", record["m40"]["qemu"],
                                     live["installed"], m51["PRIORITIES"])
        m53.require(json.loads(json.dumps(restored)) == observed["history"],
                    f"{role} notification trial clean restoration differs")
        restorations[f"notification_send_{role}"] = sha256(
            json.dumps(restored, sort_keys=True).encode()).hexdigest()
    processor = {}
    for case in m53.trial_policy.image.CPU:
        processor[case] = processor_denied(
            directory / "clean", record["m40"]["qemu"],
            baseline, m51["PRIORITIES"], case)
        restored = reader["history"](directory / "restored", record["m40"]["qemu"],
                                     live["installed"], m51["PRIORITIES"])
        m53.require(json.loads(json.dumps(restored)) == observed["history"],
                    f"{case}: clean A0/B0/A2 restoration differs")
        restorations[case] = sha256(
            json.dumps(restored, sort_keys=True).encode()).hexdigest()
    halt = debug_halt_denied(directory / "clean", record["m40"]["qemu"],
                             baseline, m51["PRIORITIES"])
    restored = reader["history"](directory / "restored", record["m40"]["qemu"],
                                 live["installed"], m51["PRIORITIES"])
    m53.require(json.loads(json.dumps(restored)) == observed["history"],
                "debug-halt trial clean A0/B0/A2 restoration differs")
    restorations["debug_halt"] = sha256(
        json.dumps(restored, sort_keys=True).encode()).hexdigest()
    again, again_observed, _ = check(directory)
    m53.require(again == record and again_observed == observed
                and sources() == before and m53.sources() == prior,
                "M5.3 direct input changed during live trial")
    evidence = ROOT / ".evidence/m53-direct"
    evidence.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(dir=evidence)) / "result.json"
    payload = dict(sources={**prior, **before},
                   m51_record=sha(directory / "record.json"),
                   m51_observe=sha(directory / "observe.json"),
                   m40_manifest=record["m40"]["manifest"],
                   kernel=record["kernel"],
                   loader=record["artifacts"]["clean"]["loader.img"],
                   restored_loader=record["artifacts"]["restored"]["loader.img"],
                   faults=faults, notification_send=signals, processor=processor,
                   debug_halt=halt,
                   restored_histories=restorations,
                   live_switches=live["switches"], extended_cpu=extended_cpu,
                   status="LOCAL B STORE, A/B NOTIFICATION, A PROCESSOR AND DEBUG-HALT DENIALS; MINT/FP OPEN")
    output.write_text(json.dumps(payload, indent=2) + "\n")
    print("PASS M5.3 B store, A/B notification, A processor and debug-halt denials; mint/FP OPEN")
    print("B fault words", {case: hex(item["fault_word"]) for case, item in faults.items()})
    print("M5.3 B direct evidence", output)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--record", required=True, type=Path)
    args = parser.parse_args()
    directory = args.record.resolve()
    if args.action == "check":
        check(directory)
        print("PASS M5.3 B input and restoration pins; live fault trial not run")
    else:
        run(directory)


if __name__ == "__main__":
    try:
        main()
    except (m53.Mismatch, OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"FAIL M5.3 direct: {exc}")
