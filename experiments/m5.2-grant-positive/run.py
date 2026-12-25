"""Test whether the pinned Microkit SDF can express a Grant-positive image."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M51 = runpy.run_path(str(ROOT / "experiments/m5.1-read/run.py"))
M50 = runpy.run_path(str(ROOT / "experiments/m5.0-layout/run.py"))
M40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
M2 = runpy.run_path(str(ROOT / "experiments/m2-microkit-boot/run.py"))


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def variant(builder, sdk, clean, work, name, edit):
    directory = work / name
    directory.mkdir()
    for role in ("A.elf", "B.elf", "service.elf"):
        shutil.copyfile(clean / role, directory / role)
    xml = edit((clean / "system.xml").read_text())
    (directory / "system.xml").write_text(xml)
    cmd = [str(builder), "system.xml", "--board", M2["BOARD"],
           "--config", "release", "-o", "loader.img", "--capdl-json", "capdl.json"]
    process = subprocess.run(cmd, cwd=directory, env=M2["ENV"],
                             capture_output=True, text=True, timeout=60)
    return directory, process


def audit(record_dir, m40_dir, archive):
    clean = record_dir / "clean"
    baseline = json.loads((record_dir / "record.json").read_text())
    for name in ("xml", "A.elf", "B.elf", "service.elf", "loader.img", "capdl.json"):
        pin = M51["PINS"][name]
        file = "system.xml" if name == "xml" else name
        require(sha(clean / file) == pin, f"changed clean M5.1 {file}")
        if file in baseline["artifacts"]["clean"]:
            require(sha(clean / file) == baseline["artifacts"]["clean"][file],
                    f"recorded M5.1 {file} differs")
    spec = json.loads((clean / "capdl.json").read_text())
    objects = {o["name"]: o["object"] for o in spec["objects"]}
    service = {row["slot"]: row["cap"] for row in
               objects["cnode_service"]["CNode"]["slots"]}
    a = {row["slot"]: row["cap"] for row in
         objects["cnode_A"]["CNode"]["slots"]}
    require(set(service) == {1, 3, 4} and all("CNode" not in cap for cap in service.values()),
            "service already has a CNode cap or unexpected slot")
    require(a[75]["Endpoint"]["rights"] ==
            dict(read=False, write=True, grant=False, grant_reply=True),
            "A call right differs")
    require(sha(archive) == M2["HOSTS"][("Darwin", "arm64")][2],
            "Microkit archive pin differs")
    for name, pin in M40["DISABLED"].items():
        require(sha(m40_dir / "restricted" / name) == pin,
                f"restricted {name} differs")
    output_root = ROOT / ".evidence/m52-grant-positive"
    output_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=output_root))
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        work = Path(tmp)
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(work),
                        "microkit-sdk-2.4.0/bin/microkit",
                        "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
                        "microkit-sdk-2.4.0/VERSION"], check=True, timeout=60)
        sdk = work / "microkit-sdk-2.4.0"
        builder = sdk / "bin/microkit"
        builder_digest = sha(builder)
        require(builder_digest == M50["PINS"]["microkit"],
                "Microkit builder pin differs")
        board = sdk / "board/qemu_virt_aarch64/release"
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            shutil.copyfile(m40_dir / "restricted" / name, board / target)
            require(sha(board / target) == M40["DISABLED"][name],
                    f"packaged {name} differs")
        service_anchor = '<program_image path="service.elf" />'
        channel_anchor = 'pd="A" id="1" pp="true" notify="false"'
        cases = {
            "supported_tcb": lambda xml: xml.replace(service_anchor,
                service_anchor + '\n    <cspace><cap_tcb slot="1" pd="A"/></cspace>', 1),
            "cnode": lambda xml: xml.replace(service_anchor,
                service_anchor + '\n    <cspace><cap_cnode slot="1" pd="service"/></cspace>', 1),
            "grant": lambda xml: xml.replace(channel_anchor,
                channel_anchor + ' grant="true"', 1),
        }
        results = {}
        for name, edit in cases.items():
            directory, process = variant(builder, sdk, clean, work, name, edit)
            message = process.stdout + process.stderr
            results[name] = dict(exit=process.returncode, message=message,
                                 xml_sha256=sha(directory / "system.xml"))
            if name == "supported_tcb":
                require(process.returncode == 0, "documented cap_tcb control failed")
                changed = json.loads((directory / "capdl.json").read_text())
                roots = {o["name"]: o["object"] for o in changed["objects"]}
                slots = roots["cnode_service_root"]["CNode"]["slots"]
                require(any(row["slot"] == 1 and "Tcb" in row["cap"] for row in slots),
                        "cap_tcb missing from generated service root")
                results[name]["loader_sha256"] = sha(directory / "loader.img")
            elif name == "cnode":
                require(process.returncode != 0 and
                        "Cap type: 'cnode' is not supported" in message,
                        "cap_cnode did not fail by name")
            else:
                require(process.returncode != 0 and
                        "invalid attribute 'grant' on element 'end'" in message,
                        "Grant attribute did not fail by name")
    result = dict(base_revision="624bae6c46c6fc7ce706c349201a8c2e715da268",
                  source_sha256=sha(HERE / "run.py"),
                  inputs=dict(m51_record=sha(record_dir / "record.json"),
                              m51_loader=sha(clean / "loader.img"),
                              m40_manifest=sha(m40_dir / "manifest.json"),
                              sdk_archive=sha(archive), builder=builder_digest),
                  cases=results,
                  status="PINNED SDF CANNOT EXPRESS GRANT-POSITIVE RECEIVER IMAGE; NO GUEST RUN")
    output = evidence / "audit.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("audit", "all"))
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--m40", type=Path, required=True)
    parser.add_argument("--sdk-archive", type=Path, required=True)
    args = parser.parse_args()
    output = audit(args.record.resolve(), args.m40.resolve(),
                   args.sdk_archive.resolve())
    print("Evidence", output)
    if args.action == "all":
        sys.exit("FAIL M5.2: Grant-positive image requires builder or initialiser change")
    print("PASS pinned builder feasibility audit; transfer remains open")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M5.2 feasibility audit: {exc}")
