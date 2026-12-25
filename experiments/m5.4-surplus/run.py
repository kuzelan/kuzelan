"""Run M5.4's live surplus notification-right control on pinned M5.1 images."""

import argparse
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M51 = ROOT / "experiments/m5.1-read"
sys.path.insert(0, str(ROOT / "experiments/m5.0-layout"))
sys.path.insert(0, str(M51))

import observe  # noqa: E402  pinned installed decoder and fresh boot capture
import read_observe  # noqa: E402  pinned A0/B0/A2 observer
from policy import Mismatch, inspect, require  # noqa: E402
from surplus import (generated_delta, installed_delta, installed_surplus,
                     require_rejection)  # noqa: E402


def local_sources(m51):
    return {str(path.relative_to(ROOT)): m51.sha(path) for path in
            (HERE / "run.py", HERE / "surplus.py", HERE / "test_surplus.py")}


def m51_module():
    spec = importlib.util.spec_from_file_location("m51_run", M51 / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pinned_record(directory):
    """Require the complete existing M5.1 source and image identity."""
    m51 = m51_module()
    record_path = directory / "record.json"
    record = json.loads(record_path.read_text())
    require(record["sources"] == m51.sources(), "M5.1 source pin mismatch")
    require(record["artifacts"]["clean"]["loader.img"] == m51.PINS["loader.img"]
            and record["artifacts"]["clean"]["capdl.json"] == m51.PINS["capdl.json"],
            "M5.1 clean pin mismatch")
    require(all(record["artifacts"]["clean"][role] == m51.PINS[role]
                for role in ("A.elf", "B.elf", "service.elf")),
            "M5.1 role ELF pin mismatch")
    require(set(record["artifacts"]) == {"clean", "notify", "mapped", "restored"},
            "M5.1 image set mismatch")
    require(m51.sha(directory / "kernel.elf") == record["kernel"],
            "M5.1 kernel pin mismatch")
    for name, artifacts in record["artifacts"].items():
        require(set(artifacts) == {"system.xml", "loader.img", "capdl.json",
                                   "A.elf", "B.elf", "service.elf"},
                f"{name}: artifact set mismatch")
        for file, digest in artifacts.items():
            require(m51.sha(directory / name / file) == digest,
                    f"{name}/{file}: pin mismatch")
        require(m51.sha(directory / name / "initialiser.elf") == record["initialiser"]
                and m51.sha(directory / name / "monitor.elf") == record["monitor"],
                f"{name}: setup ELF pin mismatch")
        require(all(artifacts[role] == record["artifacts"]["clean"][role]
                    for role in ("A.elf", "B.elf", "service.elf")),
                f"{name}: role ELF differs from clean")
    clean_xml = (directory / "clean/system.xml").read_text()
    changed_xml = clean_xml.replace('pd="A" id="1" pp="true" notify="false"',
                                    'pd="A" id="1" pp="true" notify="true"')
    require(changed_xml != clean_xml
            and (directory / "notify/system.xml").read_text() == changed_xml
            and (directory / "restored/system.xml").read_text() == clean_xml,
            "notification XML change or restoration differs")
    require((directory / "restored/loader.img").read_bytes()
            == (directory / "clean/loader.img").read_bytes(),
            "restored loader differs from clean bytes")
    clean = json.loads((directory / "clean/capdl.json").read_text())
    changed = json.loads((directory / "notify/capdl.json").read_text())
    restored = json.loads((directory / "restored/capdl.json").read_text())
    require(restored == clean, "restored generated graph differs")
    require(inspect(clean, m51.PRIORITIES) == record["generated"],
            "clean generated policy differs")
    generated_right = generated_delta(clean, changed)
    try:
        inspect(changed, m51.PRIORITIES)
    except Mismatch as exc:
        generated_rejection = require_rejection(exc, "A: unintended CSpace right [11]")
    else:
        raise Mismatch("surplus generated graph accepted")
    require(record["controls"]["notify"] == generated_rejection,
            "M5.1 notification control record differs")
    return m51, record, generated_right, generated_rejection


def run(directory):
    directory = Path(directory).resolve()
    m51, record, generated_right, generated_rejection = pinned_record(directory)
    own_sources = local_sources(m51)
    qemu_sha = record["m40"]["qemu"]
    observe.qemu_command(qemu_sha)  # executable must match the M4.0 pin
    clean = observe.capture(directory / "clean", qemu_sha,
                            m51.PRIORITIES, read_observe.ROLES)
    try:
        observe.capture(directory / "notify", qemu_sha,
                        m51.PRIORITIES, read_observe.ROLES)
    except Mismatch as exc:
        installed_rejection = require_rejection(
            exc, "A: unintended installed CSpace authority")
    else:
        raise Mismatch("surplus installed graph accepted")
    with patch.object(observe, "installed", installed_surplus):
        surplus = observe.capture(directory / "notify", qemu_sha,
                                  m51.PRIORITIES, read_observe.ROLES)
    installed_right = installed_delta(clean["installed"], surplus["installed"])
    require({entry["role"] for entry in surplus["entries"]}
            == {"A", "B", "service", "monitor"},
            "surplus boot did not reach every child entry")
    with patch.object(read_observe, "installed", installed_surplus):
        surplus_history = read_observe.history(
            directory / "notify", qemu_sha, surplus["installed"], m51.PRIORITIES)
    clean_history = read_observe.history(
        directory / "clean", qemu_sha, clean["installed"], m51.PRIORITIES)
    restored = observe.capture(directory / "restored", qemu_sha,
                               m51.PRIORITIES, read_observe.ROLES)
    require(restored["installed"] == clean["installed"],
            "restored installed state differs")
    restored_history = read_observe.history(
        directory / "restored", qemu_sha, restored["installed"], m51.PRIORITIES)
    require(surplus_history == clean_history == restored_history,
            "surplus or restored A0/B0/A2 history differs")
    require(len(surplus_history["ingress"]) == 3
            and surplus_history["service_trace_count"] == 3,
            "missing live read sample")
    _, after, _, _ = pinned_record(directory)
    require(after == record and local_sources(m51) == own_sources,
            "source or M5.1 record changed during observation")
    return {"source_revision": record["base"],
            "record_sha256": m51.sha(directory / "record.json"),
            "sources": {**record["sources"], **own_sources},
            "artifacts": record["artifacts"],
            "kernel_sha256": record["kernel"], "qemu_sha256": qemu_sha,
            "generated_surplus": generated_right,
            "generated_rejection": generated_rejection,
            "installed_surplus": installed_right,
            "installed_rejection": installed_rejection,
            "clean": clean, "surplus": surplus, "restored": restored,
            "clean_history": clean_history, "surplus_history": surplus_history,
            "restored_history": restored_history,
            "status": "LOCAL M5.4 CONTROL; ACCEPTANCE OPEN"}


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m5.4", description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--record", required=True,
                        help="fresh existing pinned M5.1 record directory")
    parser.add_argument("--output", type=Path,
                        help="ignored local JSON observation file, required for all")
    args = parser.parse_args()
    directory = Path(args.record).resolve()
    if args.action == "check":
        pinned_record(directory)
        print("PASS M5.4 pinned image and generated surplus check; live gate not run")
    else:
        require(args.output is not None, "all requires --output")
        result = run(directory)
        output = args.output.resolve()
        require(".evidence" in output.parts, "output must be in ignored .evidence")
        output.parent.mkdir(parents=True, exist_ok=True)
        require(not output.exists(), "observation output already exists")
        output.write_text(json.dumps(result, indent=2) + "\n")
        print("PASS M5.4 local surplus control; acceptance OPEN")
        print("M5.4 observation", output)
        print("M5.4 source record SHA-256", result["record_sha256"])
        print("M5.4 surplus loader SHA-256", result["artifacts"]["notify"]["loader.img"])


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"FAIL M5.4: {exc}")
