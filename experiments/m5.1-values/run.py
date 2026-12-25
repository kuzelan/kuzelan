"""Build disposable M5.1 service images with present A2 boundary values."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M51 = HERE.parent / "m5.1-read"
M50 = HERE.parent / "m5.0-layout"
M2 = HERE.parent / "m2-microkit-boot"
M52 = HERE.parent / "m5.2-adversarial"
sys.path.insert(0, str(M50))
from policy import Mismatch, inspect, require  # noqa: E402

VALUES = {"zero": 0, "max": 0xffff_ffff}
ORIGINAL_ROWS = "[[Some(11), Some(111), None], [Some(22), Some(222), None]]"
ORIGINAL_INCLUDE = 'include!("../m1-verified-read/src/core.rs");'
KERNEL_PAYLOAD = "0729c269a0619be34bb1a1ed8034c1b14ccdad82705c2e7666e4cb4e2d098bb0"
ORIGINAL_SERVICE_SHA = "c0aaa2ea20f0f5aa27cf50187e81774e7f77482de3beffed1bacdc848a233ef1"
# (generated source, linked service, loader, capDL) on the pinned host.
PINS = {
    "zero": ("d1897b5ede34d040683ad751fb433e0f79b5d888c1a70fe262e491537cdb2430", "4dd1d9466a990942564355d1e9893a9aa85ffbb074d5d9d0b89ffab11d60a655", "8448facdb2f594289a8625363170a12e73df76a9305bde2fb6a6b2626ed32c6d", "72d184e2b4e77f88fb6115a91433c6e4ddcdef2b84f3d08e3dcc5adc613a9f8b"),
    "max": ("77ec42b32b1c5ac82e4b6707b5a98dd1bbd6260d1c7eb27af5780c11591aecc9", "1f26cfdebc4b491c609bdafcccce5fb644658ce6ad68ac5626ea2c08fb3b8e4f", "2c15cb61982a278b2f8fba08d248480ce38d2b6ff4e59c5ca01733ae5adc8c1c", "db783c566fc5e869ed29b6b71e6a72025503c6dc40552d9b0258336005c96d26"),
}


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources(m51):
    files = (HERE / "run.py", HERE / "observe.py", HERE / "test_values.py", M52 / "run.py", M51 / "service.rs",
             M51 / "client.rs", M51 / "read_observe.py", M51 / "system.xml")
    result = m51["sources"]()
    result.update({str(path.relative_to(ROOT)): sha(path) for path in files})
    return result


def variant_source(value):
    require(value in VALUES.values(), "unreviewed A2 value")
    require(sha(M51 / "service.rs") == ORIGINAL_SERVICE_SHA, "original service source changed")
    original = (M51 / "service.rs").read_text()
    require(original.count(ORIGINAL_ROWS) == 1 and original.count(ORIGINAL_INCLUDE) == 1,
            "original service source is not the reviewed transform input")
    replaced = original.replace(ORIGINAL_ROWS,
        f"[[Some(11), Some(111), Some({value})], [Some(22), Some(222), None]]")
    # Keep the exact M1 file, without copying or changing its read body.
    replaced = replaced.replace(ORIGINAL_INCLUDE,
        'include!(concat!(env!("KUZELAN_M1_CORE_DIR"), "/core.rs"));')
    return replaced


def matching_m40(base_record, m51, m40):
    root = ROOT / ".evidence/m40-build"
    for path in sorted(root.iterdir()):
        if not path.is_dir() or not (path / "manifest.json").is_file() or not (path / "probe.json").is_file():
            continue
        if sha(path / "manifest.json") != base_record["m40"]["manifest"] or sha(path / "probe.json") != base_record["m40"]["probe"]:
            continue
        require(m51["check_m40"](path, m40) == base_record["m40"],
                "M4.0 source control differs from M5.1 record")
        return path
    raise Mismatch("matching fresh M4.0 record missing from ignored .evidence/m40-build")


def base_image(record_path, m51, m40):
    record_path = Path(record_path).resolve()
    base = record_path if record_path.is_dir() else record_path.parent
    base_record = json.loads((base / "record.json").read_text())
    require(base_record["sources"] == m51["sources"](),
            "M5.1 source differs from supplied record")
    require(base_record["artifacts"]["clean"]["loader.img"] == m51["PINS"]["loader.img"]
            and base_record["artifacts"]["clean"]["capdl.json"] == m51["PINS"]["capdl.json"],
            "M5.1 baseline image differs")
    for name, artifacts in base_record["artifacts"].items():
        require(all(sha(base / name / file) == digest for file, digest in artifacts.items()),
                f"M5.1 {name} artifact changed")
        require(sha(base / name / "initialiser.elf") == base_record["initialiser"]
                and sha(base / name / "monitor.elf") == base_record["monitor"],
                f"M5.1 {name} runtime artifact changed")
    require(sha(base / "kernel.elf") == base_record["kernel"],
            "M5.1 source-built kernel artifact changed")
    observed = json.loads((base / "observe.json").read_text())
    require(observed["record_sha256"] == sha(base / "record.json")
            and observed["status"] == "LOCAL OBSERVATION; M5.1 ACCEPTANCE OPEN",
            "supplied M5.1 record lacks completed local observation")
    return base, base_record, matching_m40(base_record, m51, m40)


def build(record_path):
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "M5.1 value controls cover the pinned Apple Silicon QEMU host only")
    m51 = runpy.run_path(str(M51 / "run.py"))
    m50 = runpy.run_path(str(M50 / "run.py"))
    m52 = runpy.run_path(str(M52 / "run.py"))
    m2 = runpy.run_path(str(M2 / "run.py"))
    before = sources(m51)
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    base, base_record, m40_path = base_image(record_path, m51, m40)
    root = ROOT / ".evidence/m51-values"
    root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=root))
    with tempfile.TemporaryDirectory(dir=evidence) as temp:
        work = Path(temp)
        archive = m2["ARCHIVE"]
        require(archive.is_file() and sha(archive) == m2["HOSTS"][("Darwin", "arm64")][2],
                "changed pinned Microkit SDK archive")
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(work),
                        "microkit-sdk-2.4.0/bin/microkit",
                        "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
                        "microkit-sdk-2.4.0/VERSION"], check=True, timeout=60)
        sdk = work / "microkit-sdk-2.4.0"
        board = sdk / "board/qemu_virt_aarch64/release"
        require(sha(sdk / "bin/microkit") == m50["PINS"]["microkit"],
                "changed Microkit builder")
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            shutil.copyfile(Path(m40_path).resolve() / "restricted" / name, board / target)
            require(sha(board / target) == m40["DISABLED"][name],
                    f"wrong restricted kernel input {name}")
        outputs = {}
        for case, value in VALUES.items():
            case_work = work / case
            case_work.mkdir()
            generated_source = case_work / "service.rs"
            generated_source.write_text(variant_source(value))
            for role in ("A.elf", "B.elf"):
                shutil.copyfile(base / "clean" / role, case_work / role)
            m52["rust"](m2, board, generated_source, case_work / "service.elf",
                        env={"KUZELAN_M1_CORE_DIR": str((HERE.parent / "m1-verified-read/src").resolve())})
            built, graph = m51["build_image"](m2, sdk, case_work, "image",
                                                (M51 / "system.xml").read_text())
            require(inspect(graph, m51["PRIORITIES"]) == base_record["generated"],
                    f"{case}: generated authority differs from clean M5.1")
            payload = m50["kernel_payload"]((board / "elf/sel4.elf").read_bytes(),
                                             (built / "loader.img").read_bytes())
            require(payload["sha256"] == KERNEL_PAYLOAD,
                    f"{case}: changed complete kernel load bytes")
            m51["save_image"](built, evidence / case, board)
            hashes = {name: sha(evidence / case / name) for name in
                      ("system.xml", "loader.img", "capdl.json", "A.elf", "B.elf",
                       "service.elf", "initialiser.elf", "monitor.elf")}
            require(hashes["A.elf"] == m51["PINS"]["A.elf"]
                    and hashes["B.elf"] == m51["PINS"]["B.elf"]
                    and hashes["initialiser.elf"] == m50["PINS"]["initialiser"]
                    and hashes["monitor.elf"] == m50["PINS"]["monitor"],
                    f"{case}: changed original role or runtime ELF")
            require((sha(generated_source), hashes["service.elf"], hashes["loader.img"],
                     hashes["capdl.json"]) == PINS[case],
                    f"{case}: unreviewed source or image bytes")
            outputs[case] = dict(value=value, generated_source_sha256=sha(generated_source),
                                 hashes=hashes, kernel_payload=payload)
        restore_work = work / "restored-work"
        restore_work.mkdir()
        for role in ("A.elf", "B.elf", "service.elf"):
            shutil.copyfile(base / "clean" / role, restore_work / role)
        restored, graph = m51["build_image"](m2, sdk, restore_work, "image",
                                                 (M51 / "system.xml").read_text())
        require(inspect(graph, m51["PRIORITIES"]) == base_record["generated"],
                "restored generated authority differs")
        m51["save_image"](restored, evidence / "restored", board)
        restored_hashes = {name: sha(evidence / "restored" / name) for name in
                           ("system.xml", "loader.img", "capdl.json", "A.elf", "B.elf",
                            "service.elf", "initialiser.elf", "monitor.elf")}
        require(restored_hashes["loader.img"] == m51["PINS"]["loader.img"]
                and restored_hashes["capdl.json"] == m51["PINS"]["capdl.json"]
                and restored_hashes["service.elf"] == m51["PINS"]["service.elf"],
                "restored original image bytes differ")
        record = dict(sources=before, m40=base_record["m40"],
                      base_record_sha256=sha(base / "record.json"),
                      base_loader=base_record["artifacts"]["clean"]["loader.img"],
                      original_service_sha256=sha(M51 / "service.rs"),
                      m1_core_sha256=m51["PINS"]["m1_core"],
                      sdk_archive_sha256=sha(archive), builder_sha256=sha(sdk / "bin/microkit"),
                      kernel_sha256=sha(board / "elf/sel4.elf"),
                      generated=base_record["generated"], cases=outputs,
                      restored=restored_hashes, status="BUILT; LIVE VALUE RESULTS OPEN")
        require(sources(m51) == before, "value-control source changed during build")
        (evidence / "record.json").write_text(json.dumps(record, indent=2) + "\n")
    print("M5.1 values evidence", evidence.relative_to(ROOT))
    for case in VALUES:
        print(case, outputs[case]["hashes"]["loader.img"],
              outputs[case]["hashes"]["service.elf"])
    return evidence


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m5.1-values", description=__doc__)
    parser.add_argument("action", choices=("check", "build", "all"))
    parser.add_argument("--record", help="fresh observed M5.1 record directory")
    args = parser.parse_args()
    if args.action == "check":
        subprocess.run([sys.executable, "-B", str(HERE / "test_values.py"), "-v"],
                       check=True, timeout=60)
        return
    if args.record is None:
        parser.error("--record is required for build and all")
    evidence = build(args.record)
    if args.action == "all":
        runpy.run_path(str(HERE / "observe.py"))["observe"](evidence)
    else:
        print("M5.1 values build only; no live result")


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        sys.exit(f"FAIL M5.1 values: {exc}")
