"""Check the M5.1 read service's contract, rebuild it and reuse it in a job queue."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import runpy
import struct
import subprocess
import sys
import tempfile

from authority import M51, differences, loaded, read
from build import CHANNEL, M50, M52, build, build_binding, build_fixtures, rust
from fixtures import EDITS, REQUESTS, SERVICES, check_run
from history import VALUES, history
from observe import capture, inject_resume_failure
from policy import Mismatch, inspect, require

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONTRACT = HERE / "contract.json"
sha = M51["sha"]
IDENTITY = {"service.elf", "experiments/m5.1-read/service.rs",
            "experiments/m1-verified-read/src/core.rs", "experiments/m1-verified-read/src/demo.rs"}
# The service's entry point and loaded segments, the same on every host.
LOADED = "1621185ee3bf2e8d16ddb4aa416ddd21589f67956dafa871a5437cfc920c78d4"
# The Linux linker writes another label into the file.
LINUX_SERVICE = "eeb5420eca5767962c9bfdcdb1666786a3ccbad546e41a899253a965f30bc86e"
# The recorded boot images: the job queue, then all of M6.4, then the altered one of M6.5.
QUEUE_IMAGE = "2439f10b929ace01e137b260c369da2d51e04b65aabf1cbccbfe9dd83ea5e782"
IMAGES = {
    "original": {"read": M51["PINS"]["loader.img"], "claim": M52["PINS"]["forged_b0"][0],
                 "queue": QUEUE_IMAGE},
    "a0_zero": {"read": "82a19c714aed0bd40ff97a6b2c0e329b61d4ff58d7d0a8cf8c8fc0d3c716e4e0",
                "claim": "d4e327ae556a81c08c2b03cc8c1fc87ad6718fa0eefb19f3caff64bcaab0747e",
                "queue": "fe2eec46c0bbfe554087d975c8519cd5d5bf4d5fbe4fb520248f27ff8954448e"},
    "b0_absent": {"read": "36b769a83b207bed11eddd8e5dd38baf6a3d703202352ee6058f26be24a73e5b",
                  "claim": "21baa10cde431007283681e53acb51def0213fbe96b1c32a5338a8fc78f60dd0",
                  "queue": "0ca0e6df23f57cc4410333b6decb7b5beaaaaf67170bb4bc2d0e359564a2d782"},
}
IMAGES["repeated"] = IMAGES["original"]
ALTERED_IMAGE = "cd1f573fd1df9882f82ea4d0437a860f3a6029c9dfd084eb32f0c0fd72099446"
ROLES = VALUES["ROLES"]
PROGRAMS = {"read": ROLES, "claim": ROLES, "queue": ROLES | {"A": "a.elf", "B": "b.elf"}}
B_DONE = 0x20006c  # pinned B ELF init return
EXPECTED = {
    "clean": [],
    "notify": ["A slot 11: unlisted notification to service, badge 0x8, rights send"],
    "mapped": ["A: unlisted store mapping at 0x40000000, rights read, write"],
    "restored": [],
}
BINDING = ("A slot 76: unlisted endpoint to service, badge 0x8000000000000004, "
           "rights send, grant_reply")
# What the unmodified M5 checks say. The generated check reads the builder's description,
# which still shows the unused channel. Neither gives the badge.
M5_REFUSALS = {"generated": "A: unintended CSpace right [76]",
               "installed": "A: unintended installed CSpace authority"}


def sources():
    used = ("m1-verified-read/src/demo.rs", "m2-microkit-boot/serial_observer.py",
            "m4.0-platform/run.py", "m5.1-values/run.py", "m5.1-values/observe.py",
            "m5.2-adversarial/run.py", "m5.2-adversarial/probe.rs")
    paths = [CONTRACT, *HERE.glob("*.py"), *(HERE / "queue").glob("[!.]*"),
             *(HERE.parent / name for name in used)]
    return M51["sources"]() | {str(path.relative_to(ROOT)): sha(path) for path in paths}


def check_identity(identity):
    require(set(identity) == IDENTITY, "contract identity has missing or extra entries")
    for name, digest in identity.items():
        pinned = M51["PINS"][name] if name == "service.elf" else sha(ROOT / name)
        require(pinned == digest, f"contract names another {name}")


def check():
    check_identity(json.loads(CONTRACT.read_text())["identity"])
    for test in ("test_authority.py", "test_jobs.py", "test_fixtures.py"):
        subprocess.run([sys.executable, "-B", str(HERE / test), "-v"], check=True, timeout=60)
    print("PASS M6 offline checks. The contract names the pinned sources. No image checked.")


def rebuild():
    identity = json.loads(CONTRACT.read_text())["identity"]
    check_identity(identity)
    m2 = runpy.run_path(str(M51["M2"] / "run.py"))
    host = platform.system(), platform.machine()
    require(host in m2["HOSTS"], f"unsupported host {host}")
    archive, sdk = m2["ARCHIVE"], m2["HOSTS"][host][2]
    packed = archive.read_bytes() if archive.is_file() else b""
    require(sha256(packed).hexdigest() == sdk, "missing or changed SDK, run ./kuzelan m2 setup")
    rustc = dict(line.split(": ", 1) for line in m2["run"]("rustc", "-vV").splitlines()[1:])
    require(rustc["release"] == m2["RUST"], "unexpected Rust version")
    with tempfile.TemporaryDirectory(prefix="kuzelan-") as tmp:
        work, elf = Path(tmp), Path(tmp) / "service.elf"
        release = work / m2["SDK"] / "board" / m2["BOARD"] / "release"
        subprocess.run(["tar", "-xzf", "-", "-C", work, f"{release.relative_to(work)}/lib"],
                       input=packed, check=True, timeout=60)
        rust(m2, release, M51["HERE"] / "service.rs", elf)
        entry, segments = loaded(elf)
        code = struct.pack("<Q", entry) + b"".join(
            struct.pack("<4Q", *segment[:3], len(segment[3])) + segment[3] for segment in segments)
        rows = {"host": " ".join(host), "rustc": rustc["release"],
                "rustc commit": rustc["commit-hash"], "rustc host": rustc["host"],
                "LLVM": rustc["LLVM version"], "SDK archive": sdk}
        rows |= {path.name: sha(path) for path in (
            release / "lib/libmicrokit.a", release / "lib/microkit.ld",
            M51["HERE"] / "service.rs", M51["M1_CORE"], M51["M1_CORE"].with_name("demo.rs"), elf)}
        rows["loaded bytes"] = sha256(code).hexdigest()
    check_identity(identity)
    for name, value in rows.items():
        print(f"{name:13} {value}")
    require(rows["loaded bytes"] == LOADED, "rebuilt service has other loaded bytes")
    pinned = identity["service.elf"] if host[0] == "Darwin" else LINUX_SERVICE
    require(rows["service.elf"] == pinned, "rebuilt service.elf is not the pinned file")
    print("PASS M6.2 rebuilt the pinned service file for this host from source; "
          "the proof still covers only read")


def check_record(directory, record, service):
    require(record["sources"] == M51["sources"](), "M5.1 record has other sources")
    for image in ("clean", "restored"):
        require(record["artifacts"][image]["loader.img"] == M51["PINS"]["loader.img"],
                f"M5.1 record has another {image} image")
    for image in EXPECTED:
        require("loader.img" in record["artifacts"][image], f"M5.1 record lacks the {image} image")
        for file, digest in record["artifacts"][image].items():
            require(sha(directory / image / file) == digest, f"{image}/{file} changed")
    require(sha(directory / "clean/service.elf") == service, "contract names another service ELF")


def compare(directory):
    before = sources()
    contract = json.loads(CONTRACT.read_text())
    check_identity(contract["identity"])
    text = (directory / "record.json").read_bytes()
    record = json.loads(text)
    check_record(directory, record, contract["identity"]["service.elf"])
    images = {}
    for image, expected in EXPECTED.items():
        installed = read(directory / image, record["m40"]["qemu"])
        found = differences(contract, installed)
        print(f"{image}: {'; '.join(found) or 'no differences'}")
        require(found == expected, f"{image}: expected {expected or 'no differences'}")
        images[image] = dict(installed=installed, differences=found,
                             sha256=record["artifacts"][image])
    check_record(directory, record, contract["identity"]["service.elf"])
    require(sources() == before, "source changed during the run")
    evidence_root = ROOT / ".evidence/m61-contract"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    result = dict(sources=before, record_sha256=sha256(text).hexdigest(),
                  qemu_sha256=record["m40"]["qemu"], images=images)
    (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Evidence", evidence.relative_to(ROOT))
    print("PASS M6.1 permission file matches the installed M5.1 rights; acceptance OPEN")


def start(m40_path, directory, name):
    """Check the M4.0 and M5.1 records and open a new evidence directory."""
    contract = json.loads(CONTRACT.read_text())
    check_identity(contract["identity"])
    text = (directory / "record.json").read_bytes()
    record = json.loads(text)
    check_record(directory, record, contract["identity"]["service.elf"])
    m40 = runpy.run_path(str(HERE.parent / "m4.0-platform/run.py"))
    require(M51["check_m40"](m40_path, m40) == record["m40"], "M5.1 used another M4.0 record")
    observed = json.loads((directory / "observe.json").read_text())
    require(observed["record_sha256"] == sha256(text).hexdigest(),
            "observations belong to another M5.1 record")
    evidence_root = ROOT / ".evidence" / name
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    print("Evidence", evidence.relative_to(ROOT))
    return contract, record, observed, m40, evidence


def save(evidence, before, record, observed, tools, rustc, **more):
    """Write and return the build record, with the digest of every file it made."""
    require(all(record[name] == digest for name, digest in tools.items()),
            "SDK or kernel differs from the M5.1 record")
    made = dict(sources=before, m40=record["m40"], m51_record_sha256=observed["record_sha256"],
                tools=tools, rustc=rustc, **more,
                artifacts={str(path.relative_to(evidence)): sha(path)
                           for path in sorted(evidence.rglob("*")) if path.is_file()})
    text = json.dumps(made, indent=2) + "\n"
    (evidence / "record.json").write_text(text)
    made["artifacts"]["record.json"] = sha256(text.encode()).hexdigest()
    return made


def check_loader(directory, record, kernel):
    """Require the service's and kernel's loaded bytes in the boot image."""
    loader = (directory / "loader.img").read_bytes()
    for address, _, _, code in loaded(directory / "service.elf")[1]:
        at = loader.find(code)
        require(at >= 0 and loader.find(code, at + 1) < 0,
                f"service segment {address:#x} is not in the loader exactly once")
    require(M50["kernel_payload"](kernel, loader)["sha256"] == record["kernel_payload"]["sha256"],
            "loader holds another kernel")


def accept(directory, elfs, record, observed, contract, kernel):
    """Run the unmodified M5 checks and the contract comparison on one image."""
    check_loader(directory, record, kernel)
    graph = json.loads((directory / "capdl.json").read_text())
    require(inspect(graph, M51["PRIORITIES"]) == record["generated"],
            "generated snapshot differs from the M5.1 record")
    captured = capture(directory, record["m40"]["qemu"], M51["PRIORITIES"], elfs)
    found = differences(contract, read(directory, record["m40"]["qemu"]))
    require(not found, "; ".join(found))
    require(json.loads(json.dumps(captured["installed"])) == observed["clean"]["installed"],
            "installed snapshot differs from the M5.1 record")
    return captured


def ends(directory, workload):
    """Return each client's end address, result array and the array's length in words."""
    def exported(role, done, array, words):
        found = VALUES["symbols"](directory / PROGRAMS[workload][role], (done, array))
        return found[done], found[array], words

    if workload == "queue":
        return {role: exported(role, "queue_done", "QUEUE_RESULT", 12) for role in "AB"}
    results = VALUES["M51O"]["TRACE_VA"], 16  # the same in both M5.1 clients
    a = ((VALUES["M51O"]["A_DONE"], *results) if workload == "read"
         else exported("A", "M5_DONE", "M5_RESULTS", 8))
    return dict(A=a, B=(B_DONE, *results))


def finish(directory, record, evidence, made, **results):
    """Recheck every input and image, then write observe.json."""
    check_record(directory, record, M51["PINS"]["service.elf"])
    require(sources() == made["sources"] and all(sha(evidence / name) == digest
                                                 for name, digest in made["artifacts"].items()),
            "source or image changed during the run")
    (evidence / "observe.json").write_text(json.dumps(dict(
        record_sha256=made["artifacts"]["record.json"], **results), indent=2) + "\n")


def queue(m40_path, directory):
    before = sources()
    contract, record, observed, m40, evidence = start(m40_path, directory, "m63-queue")
    tools, rustc = build(evidence, m40_path, m40, directory / "clean/service.elf")
    made = save(evidence, before, record, observed, tools, rustc)
    artifacts = made["artifacts"]
    require(artifacts["clean/service.elf"] == contract["identity"]["service.elf"],
            "another service ELF")

    qemu, kernel = record["m40"]["qemu"], (evidence / "kernel.elf").read_bytes()
    # Both must have the installed rights in the M5.1 record.
    first = accept(directory / "clean", ROLES, record, observed, contract, kernel)
    second = accept(evidence / "clean", PROGRAMS["queue"], record, observed, contract, kernel)
    installed = second["installed"]
    failures = [inject_resume_failure(evidence / "clean", qemu, i, installed, M51["PRIORITIES"])
                for i in range(4)]
    seen = history(evidence / "clean", qemu, installed, ends(evidence / "clean", "queue"))
    check_run("original", "queue", seen)
    require(artifacts["clean/loader.img"] == QUEUE_IMAGE, "not the recorded queue image")

    finish(directory, record, evidence, made, m51=first, queue=second,
           resume_failures=failures, clean=seen)
    for name in ("a.elf", "b.elf", "service.elf", "loader.img", "capdl.json"):
        print(f"{name:12} {artifacts['clean/' + name]}")
    print("M5.1 and queue: same service bytes, generated rights and installed snapshot")
    for call in seen["calls"]:
        print(f"{call['caller']} asked {call['request'][1]:#x}, got {call['reply'][1:]}")
    for role, words in seen["results"].items():
        print(f"{role} QUEUE_RESULT {words}")
    print("PASS M6.3 the queue uses the unchanged service with the same rights; acceptance OPEN")


def show(workload, seen):
    """Print one table row: each call in service order, then the jobs each queue admitted."""
    for call in seen["calls"]:
        word, (_, status, value) = call["request"][1], call["reply"]
        print(f"  {call['caller']}:{'AB'[word & 255]}{word >> 8} {status},{value}", end="")
    admitted = ", ".join(f"{role} {words[4]}" for role, words in seen["results"].items())
    print(f"  admitted {admitted}" if workload == "queue" else "")


def fixtures(m40_path, directory):
    before = sources()
    contract, record, observed, m40, evidence = start(m40_path, directory, "m64-fixtures")
    tools, rustc = build_fixtures(evidence, m40_path, m40, directory / "clean")
    made = save(evidence, before, record, observed, tools, rustc,
                edits={name: change and [hex(word) for word in change]
                       for name, change in EDITS.items()})
    kernel, setups, seen = (evidence / "kernel.elf").read_bytes(), {}, {}
    print("Each call as caller:cell status,value. Status 0 is Denied, 1 Missing, 2 Value.")
    for fixture in EDITS:
        for workload in REQUESTS:
            name = f"{fixture}-{workload}"
            print(f"{name:16}", end="", flush=True)
            setups[name] = accept(evidence / name, PROGRAMS[workload], record, observed,
                                  contract, kernel)
            seen[name] = history(evidence / name, record["m40"]["qemu"],
                                 setups[name]["installed"], ends(evidence / name, workload))
            check_run(fixture, workload, seen[name])
            show(workload, seen[name])
    require(all(seen[f"original-{workload}"] == seen[f"repeated-{workload}"]
                for workload in REQUESTS), "the repeated original fixture differs")
    artifacts = made["artifacts"]
    require(all(artifacts[f"{fixture}-{workload}/service.elf"] == SERVICES[fixture]
                for fixture in EDITS for workload in REQUESTS), "a table ran on another service")
    require(all(artifacts[f"{fixture}-{workload}/loader.img"] == IMAGES[fixture][workload]
                for fixture in EDITS for workload in REQUESTS), "not the recorded images")

    finish(directory, record, evidence, made, setups=setups, histories=seen)
    print("PASS M6.4 only the changed cell differs and A's denial is the same without B0; "
          "acceptance OPEN")


def binding(m40_path, directory):
    before = sources()
    contract, record, observed, m40, evidence = start(m40_path, directory, "m65-binding")
    tools, rustc = build_binding(evidence, m40_path, m40, directory / "clean/service.elf")
    clean, extra, restored = (evidence / name for name in ("clean", "extra", "restored"))
    images = ((extra / name).read_bytes() for name in ("built.img", "loader.img"))
    edits = [(at, *pair) for at, pair in enumerate(zip(*images, strict=True)) if pair[0] != pair[1]]
    require([edit[1:] for edit in edits] == [(5, 4)], "extra: other edits than one byte, 5 to 4")
    made = save(evidence, before, record, observed, tools, rustc, inserted_channel=CHANNEL,
                loader_edit=dict(zip(("offset", "old", "new"), edits[0])))
    artifacts = made["artifacts"]
    require(artifacts["clean/service.elf"] == contract["identity"]["service.elf"]
            and artifacts["restored/loader.img"] == artifacts["clean/loader.img"]
            and all(artifacts[f"extra/{file}"] == artifacts[f"clean/{file}"]
                    for file in ("a.elf", "b.elf", "service.elf")),
            "another service or client ELF, or the restored image differs")

    qemu, kernel = record["m40"]["qemu"], (evidence / "kernel.elf").read_bytes()
    elfs, priorities = PROGRAMS["queue"], M51["PRIORITIES"]
    setup = accept(clean, elfs, record, observed, contract, kernel)
    installed, clients = setup["installed"], ends(clean, "queue")
    seen = history(clean, qemu, installed, clients)
    check_run("original", "queue", seen)

    check_loader(extra, record, kernel)
    found = differences(contract, read(extra, qemu))
    require(found == [BINDING],
            f"extra: expected only {BINDING}; found {'; '.join(found) or 'no differences'}")
    refused, graph = {}, json.loads((extra / "capdl.json").read_text())
    for name, check, inputs in (("generated", inspect, (graph, priorities)),
                                ("installed", capture, (extra, qemu, priorities, elfs))):
        try:
            check(*inputs)
        except Mismatch as exc:
            refused[name] = str(exc)
    require(refused == M5_REFUSALS, f"extra: the M5 checks said {refused}")
    altered = history(extra, qemu, installed, clients, altered=True)
    require(altered == seen, "extra: other calls, results or store than the clean image")

    again = accept(restored, elfs, record, observed, contract, kernel)
    repeated = history(restored, qemu, installed, clients)
    require(repeated == seen, "restored image behaves differently")
    require((artifacts["clean/loader.img"], artifacts["extra/loader.img"])
            == (QUEUE_IMAGE, ALTERED_IMAGE), "not the recorded images")

    finish(directory, record, evidence, made, clean=setup, clean_history=seen,
           extra=dict(differences=found, m5=refused, history=altered),
           restored=again, restored_history=repeated)
    for name in ("clean/loader.img", "extra/built.img", "extra/loader.img",
                 "restored/loader.img"):
        print(f"{name:19} {artifacts[name]}")
    print(f"extra: loader byte {made['loader_edit']['offset']:#x} changed from 5 to 4")
    print(f"extra: {found[0]}")
    for name, text in refused.items():
        print(f"extra: the M5 {name} check says '{text}'")
    print("extra: same calls, queue results and store as clean")
    print("restored: same image, rights, calls, queue results and store as clean")
    print("PASS M6.5 the permission check names the unauthorised capability; acceptance OPEN")


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m6", description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("check", help="check the contract's digests and run the unit tests")
    actions.add_parser("rebuild", help="rebuild the service from the pinned SDK and compiler")
    live = actions.add_parser("contract", help="compare the images of an M5.1 record")
    live.add_argument("--record", type=Path, required=True, help="M5.1 evidence directory")
    for name, text in (("queue", "build and observe the job queue on the service"),
                       ("fixtures", "run both applications with changed tables"),
                       ("binding", "add an unauthorised capability and require its name")):
        reuse = actions.add_parser(name, help=text)
        reuse.add_argument("--m40", type=Path, required=True, help="M4.0 evidence directory")
        reuse.add_argument("--record", type=Path, required=True, help="M5.1 evidence directory")
    args = parser.parse_args()
    if args.action == "check":
        check()
    elif args.action == "rebuild":
        rebuild()
    elif args.action == "queue":
        queue(args.m40.resolve(), args.record.resolve())
    elif args.action == "fixtures":
        fixtures(args.m40.resolve(), args.record.resolve())
    elif args.action == "binding":
        binding(args.m40.resolve(), args.record.resolve())
    else:
        compare(args.record.resolve())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M6: {exc}")
