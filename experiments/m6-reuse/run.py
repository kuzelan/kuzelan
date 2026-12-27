"""Compare the M5.1 read service's contract file with its sources and installed rights."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from authority import M51, differences, read
from policy import require

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CONTRACT = HERE / "contract.json"
sha = M51["sha"]
IDENTITY = {"service.elf", "experiments/m5.1-read/service.rs",
            "experiments/m1-verified-read/src/core.rs"}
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
    live = actions.add_parser("contract", help="compare the images of an M5.1 record")
    live.add_argument("--record", type=Path, required=True, help="M5.1 evidence directory")
    args = parser.parse_args()
    if args.action == "check":
        check()
    else:
        compare(args.record.resolve())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M6: {exc}")
