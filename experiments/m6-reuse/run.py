"""Check the M5.1 read service's contract file and rebuild its ELF."""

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
from policy import require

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
    return M51["sources"]() | {str(path.relative_to(ROOT)): sha(path) for path in
                               (HERE / "run.py", HERE / "authority.py",
                                HERE / "test_authority.py", CONTRACT)}


def check_identity(identity):
    require(set(identity) == IDENTITY, "contract identity has missing or extra entries")
    for name, digest in identity.items():
        pinned = M51["PINS"][name] if name == "service.elf" else sha(ROOT / name)
        require(pinned == digest, f"contract names another {name}")


def check():
    check_identity(json.loads(CONTRACT.read_text())["identity"])
    subprocess.run([sys.executable, "-B", str(HERE / "test_authority.py"), "-v"],
                   check=True, timeout=60)
    print("PASS M6.1 contract names the pinned sources and service ELF; no image checked")


def rebuild():
    identity = json.loads(CONTRACT.read_text())["identity"]
    check_identity(identity)
    m2 = runpy.run_path(str(M51["M2"] / "run.py"))
    rust = runpy.run_path(str(HERE.parent / "m5.2-adversarial/run.py"))["rust"]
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


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m6", description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("check", help="check the contract's digests and run the unit tests")
    actions.add_parser("rebuild", help="rebuild the service from the pinned SDK and compiler")
    live = actions.add_parser("contract", help="compare the images of an M5.1 record")
    live.add_argument("--record", type=Path, required=True, help="M5.1 evidence directory")
    args = parser.parse_args()
    if args.action == "check":
        check()
    elif args.action == "rebuild":
        rebuild()
    else:
        compare(args.record.resolve())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M6: {exc}")
