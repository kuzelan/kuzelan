"""Check the M5.1 read service's contract file, rebuild its ELF and reuse it in a job queue."""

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
from build import M50, build, rust
from history import VALUES, history
from jobs import ANSWERS, REQUESTS, expected
from observe import capture, inject_resume_failure
from policy import inspect, require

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
EXPECTED = {
    "clean": [],
    "notify": ["A slot 11: unlisted notification to service, badge 0x8, rights send"],
    "mapped": ["A: unlisted store mapping at 0x40000000, rights read, write"],
    "restored": [],
}


def sources():
    used = ("m1-verified-read/src/demo.rs", "m2-microkit-boot/serial_observer.py",
            "m4.0-platform/run.py", "m5.1-values/run.py", "m5.1-values/observe.py",
            "m5.2-adversarial/run.py")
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
    for test in ("test_authority.py", "test_jobs.py"):
        subprocess.run([sys.executable, "-B", str(HERE / test), "-v"], check=True, timeout=60)
    print("PASS M6 offline checks. The contract names the pinned sources. No image checked.")


def rebuild():
    identity = json.loads(CONTRACT.read_text())["identity"]
    check_identity(identity)
    m2 = runpy.run_path(str(M51["M2"] / "run.py"))
    host = platform.system(), platform.machine()
    require(host in m2["HOSTS"], f"unsupported host {host}")
    archive = m2["ARCHIVE"]
    require(archive.is_file() and sha(archive) == m2["HOSTS"][host][2],
            "missing or changed SDK, run ./kuzelan m2 setup")
    rustc = dict(line.split(": ", 1) for line in m2["run"]("rustc", "-vV").splitlines()[1:])
    require(rustc["release"] == m2["RUST"], "unexpected Rust version")
    with tempfile.TemporaryDirectory(prefix="kuzelan-") as tmp:
        work, elf = Path(tmp), Path(tmp) / "service.elf"
        release = work / m2["SDK"] / "board" / m2["BOARD"] / "release"
        m2["run"]("tar", "-xzf", archive, "-C", work, f"{release.relative_to(work)}/lib")
        rust(m2, release, M51["HERE"] / "service.rs", elf)
        entry, segments = loaded(elf)
        code = struct.pack("<Q", entry) + b"".join(
            struct.pack("<4Q", *segment[:3], len(segment[3])) + segment[3] for segment in segments)
        rows = {"host": " ".join(host), "rustc": rustc["release"],
                "rustc commit": rustc["commit-hash"], "rustc host": rustc["host"],
                "LLVM": rustc["LLVM version"], "SDK archive": sha(archive)}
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
        for file, digest in record["artifacts"][image].items():
            require(sha(directory / image / file) == digest, f"{image}/{file} changed")
    require(sha(directory / "clean/service.elf") == service, "contract names another service ELF")


def compare(directory):
    before = sources()
    contract = json.loads(CONTRACT.read_text())
    check_identity(contract["identity"])
    record = json.loads((directory / "record.json").read_text())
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
    result = dict(sources=before, record_sha256=sha(directory / "record.json"),
                  qemu_sha256=record["m40"]["qemu"], images=images)
    (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Evidence", evidence.relative_to(ROOT))
    print("PASS M6.1 permission file matches the installed M5.1 rights; acceptance OPEN")


def accept(directory, elfs, record, contract, kernel):
    """Run the unmodified M5 checks and the contract comparison on one image."""
    loader = (directory / "loader.img").read_bytes()
    for address, _, _, code in loaded(directory / "service.elf")[1]:
        at = loader.find(code)
        require(at >= 0 and loader.find(code, at + 1) < 0,
                f"service segment {address:#x} is not in the loader exactly once")
    require(M50["kernel_payload"](kernel, loader)["sha256"] == record["kernel_payload"]["sha256"],
            "loader holds another kernel")
    graph = json.loads((directory / "capdl.json").read_text())
    require(inspect(graph, M51["PRIORITIES"]) == record["generated"],
            "generated snapshot differs from the M5.1 record")
    captured = capture(directory, record["m40"]["qemu"], M51["PRIORITIES"], elfs)
    found = differences(contract, read(directory, record["m40"]["qemu"]))
    require(not found, "; ".join(found))
    return captured


def check_history(seen, observed):
    """Compare one run with the brief, the contract's answers and the M5.1 store."""
    for role, requests in REQUESTS.items():
        calls = [call for call in seen["calls"] if call["caller"] == role]
        asked = [(VALUES["REQUEST_TAG"], tenant | key << 8) for tenant, key in requests]
        require([call["request"] for call in calls] == asked, f"{role}: other requests")
        replies = [call["reply"] for call in calls]
        require(replies == [(VALUES["RESPONSE_TAG"], *answer) for answer in ANSWERS[role]],
                f"{role}: other replies {replies}")
        result = expected([reply[1:] for reply in replies])
        require(seen["results"][role] == result,
                f"{role}: QUEUE_RESULT is {seen['results'][role]}, expected {result}")
    require(seen["trace_count"] == len(seen["calls"]), "service counted other calls")
    require(sha256(bytes.fromhex(seen["store"])).hexdigest()
            == observed["history"]["store_prefix_sha256"], "store differs from the M5.1 run")


def queue(m40_path, directory):
    before = sources()
    contract = json.loads(CONTRACT.read_text())
    service = contract["identity"]["service.elf"]
    check_identity(contract["identity"])
    record = json.loads((directory / "record.json").read_text())
    check_record(directory, record, service)
    m40 = runpy.run_path(str(HERE.parent / "m4.0-platform/run.py"))
    require(M51["check_m40"](m40_path, m40) == record["m40"], "M5.1 used another M4.0 record")
    observed = json.loads((directory / "observe.json").read_text())
    require(observed["record_sha256"] == sha(directory / "record.json"),
            "observations belong to another M5.1 record")
    evidence_root = ROOT / ".evidence/m63-queue"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    print("Evidence", evidence.relative_to(ROOT))
    tools, rustc = build(evidence, m40_path, m40, directory / "clean/service.elf")
    require(all(record[name] == digest for name, digest in tools.items()),
            "SDK or kernel differs from the M5.1 record")
    artifacts = {str(path.relative_to(evidence)): sha(path)
                 for path in sorted(evidence.rglob("*")) if path.is_file()}
    require(artifacts["clean/service.elf"] == service
            and artifacts["repeat/loader.img"] == artifacts["clean/loader.img"],
            "another service ELF, or the repeated build differs")
    (evidence / "record.json").write_text(json.dumps(dict(
        sources=before, m40=record["m40"], m51_record_sha256=observed["record_sha256"],
        tools=tools, rustc=rustc, artifacts=artifacts), indent=2) + "\n")

    qemu, kernel = record["m40"]["qemu"], (evidence / "kernel.elf").read_bytes()
    names = VALUES["ROLES"]
    first = accept(directory / "clean", names, record, contract, kernel)
    second = accept(evidence / "clean", names | {"A": "a.elf", "B": "b.elf"},
                    record, contract, kernel)
    installed = second["installed"]
    require(first["installed"] == installed, "the two workloads have different installed snapshots")
    require(json.loads(json.dumps(installed)) == observed["clean"]["installed"],
            "installed snapshot differs from the M5.1 record")
    failures = [inject_resume_failure(evidence / "clean", qemu, i, installed, M51["PRIORITIES"])
                for i in range(4)]
    clients = {}
    for role, elf in (("A", "a.elf"), ("B", "b.elf")):
        found = VALUES["symbols"](evidence / "clean" / elf, ("queue_done", "QUEUE_RESULT"))
        clients[role] = found["queue_done"], found["QUEUE_RESULT"], 12
    # Each history first requires its image to install the checked rights.
    seen, again = (history(evidence / image, qemu, installed, clients)
                   for image in ("clean", "repeat"))
    check_history(seen, observed)
    require(again == seen, "repeated build behaves differently")

    check_record(directory, record, service)
    require(sources() == before and all(sha(evidence / name) == digest
                                        for name, digest in artifacts.items()),
            "source or image changed during the run")
    (evidence / "observe.json").write_text(json.dumps(dict(
        record_sha256=sha(evidence / "record.json"), m51=first, queue=second,
        resume_failures=failures, clean=seen, repeat=again), indent=2) + "\n")
    for name in ("a.elf", "b.elf", "service.elf", "loader.img", "capdl.json"):
        print(f"{name:12} {artifacts['clean/' + name]}")
    print("M5.1 and queue: same service bytes, generated rights and installed snapshot")
    for call in seen["calls"]:
        print(f"{call['caller']} asked {call['request'][1]:#x}, got {call['reply'][1:]}")
    for role, words in seen["results"].items():
        print(f"{role} QUEUE_RESULT {words}")
    print("PASS M6.3 the queue uses the unchanged service with the same rights; acceptance OPEN")


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m6", description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("check", help="check the contract's digests and run the unit tests")
    actions.add_parser("rebuild", help="rebuild the service from the pinned SDK and compiler")
    live = actions.add_parser("contract", help="compare the images of an M5.1 record")
    live.add_argument("--record", type=Path, required=True, help="M5.1 evidence directory")
    reuse = actions.add_parser("queue", help="build and observe the job queue on the service")
    reuse.add_argument("--m40", type=Path, required=True, help="M4.0 evidence directory")
    reuse.add_argument("--record", type=Path, required=True, help="M5.1 evidence directory")
    args = parser.parse_args()
    if args.action == "check":
        check()
    elif args.action == "rebuild":
        rebuild()
    elif args.action == "queue":
        queue(args.m40.resolve(), args.record.resolve())
    else:
        compare(args.record.resolve())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M6: {exc}")
