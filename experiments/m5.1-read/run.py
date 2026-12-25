"""Build and observe the upstream M5.1 protected-call read image."""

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
M50 = HERE.parent / "m5.0-layout"
M2 = HERE.parent / "m2-microkit-boot"
M1_CORE = HERE.parent / "m1-verified-read/src/core.rs"
sys.path.insert(0, str(M50))
from policy import Mismatch, inspect, require  # noqa: E402

PRIORITIES = {"A": 2, "B": 1, "service": 3}
PINS = {
    "xml": "e1197683a2c10e9749d0f86a1dd817f2cb00499cf208ecb0f769fe02111980ac",
    "m1_core": "f76ef68f0e8fb3cbaad567984f0360365c994fb8db8ce1a94e9df523b260ac7b",
    "A.elf": "799e7e188062760a5c5f9c7c67e24746a8917f52fa80884b3617b899057cd8be",
    "B.elf": "10cb59d7df954de686f0d0ea69028f400f241ac336a9ecacf3f707583063de20",
    "service.elf": "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28",
    "loader.img": "f96c11b6c3bad9a4e4c7372cf0277b5c8218d0d25e5dddc09c18a0465721c5e2",
    "capdl.json": "72d184e2b4e77f88fb6115a91433c6e4ddcdef2b84f3d08e3dcc5adc613a9f8b",
}


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources():
    paths = (ROOT / "kuzelan", HERE / "run.py", HERE / "read_observe.py",
             HERE / "client.rs", HERE / "service.rs", HERE / "system.xml", M1_CORE,
             M2 / "run.py", M50 / "run.py", M50 / "policy.py", M50 / "observe.py",
             ROOT / "experiments/m3-permissions/installed.py",
             ROOT / "experiments/m3-permissions/observer.py",
             ROOT / "experiments/m3-permissions/probe.py",
             ROOT / "tools/verification/qemu_remote.py")
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def check_m40(directory, m40):
    manifest = directory / "manifest.json"
    probe = directory / "probe.json"
    build = json.loads(manifest.read_text())
    live = json.loads(probe.read_text())
    m40["check_manifest"](build, directory)
    require(live["baseline"]["kernel_sha256"] == m40["DISABLED"]["kernel.elf"],
            "live M4.0 baseline used another kernel")
    require(build["revision"] == m40["REVISION"]
            and build["sources"] == m40["sources"]()
            and live["build_sha256"] == sha(manifest),
            "changed M4.0 source control")
    require(live["baseline"]["comparison"]["verdict"] == "PASS"
            and live["extra"]["comparison"]["verdict"] == "REJECT"
            and live["restored"]["comparison"]["verdict"] == "PASS"
            and len(live["grant_controls"]) == 52
            and len(live["rejected"]) == 95,
            "M4.0 one-task controls incomplete")
    for name, digest in m40["DISABLED"].items():
        require(sha(directory / "restricted" / name) == digest
                and build["cases"]["restricted"]["sha256"][name] == digest,
                f"changed source-built kernel artifact {name}")
    return dict(manifest=sha(manifest), probe=sha(probe), qemu=build["qemu_sha256"])


def compile_roles(m2, board, work):
    lib = board / "lib"
    common = ("--edition", "2024", "--target", m2["TARGET"], "-D", "warnings",
              "-C", "panic=abort", "-C", "opt-level=s",
              "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
              "-l", "static=microkit")
    for name, cfg, source in (("A.elf", "role_a", HERE / "client.rs"),
                              ("B.elf", "role_b", HERE / "client.rs"),
                              ("service.elf", None, HERE / "service.rs")):
        args = ("--cfg", cfg) if cfg else ()
        m2["run"]("rustc", *common, *args, source, "-o", work / name, cwd=work)
        require(sha(work / name) == PINS[name], f"changed linked {name}")


def build_image(m2, sdk, work, name, xml):
    directory = work / name
    directory.mkdir()
    (directory / "system.xml").write_text(xml)
    for role in ("A.elf", "B.elf", "service.elf"):
        shutil.copyfile(work / role, directory / role)
    command = [str(sdk / "bin/microkit"), "system.xml", "--board", m2["BOARD"],
               "--config", "release", "-o", "loader.img", "-r", "report.txt",
               "--capdl-json", "capdl.json"]
    result = subprocess.run(command, cwd=directory, env=m2["ENV"], check=True,
                            capture_output=True, text=True, timeout=60)
    (directory / "build.log").write_text(result.stdout + result.stderr)
    return directory, json.loads((directory / "capdl.json").read_text())


def must_reject(spec, phrase):
    try:
        inspect(spec, PRIORITIES)
    except Mismatch as exc:
        require(phrase in str(exc), f"wrong generated rejection: {exc}")
        return str(exc)
    raise Mismatch(f"generated control accepted: {phrase}")


def save_image(source, target, board):
    target.mkdir()
    for name in ("system.xml", "loader.img", "capdl.json", "A.elf", "B.elf",
                 "service.elf"):
        shutil.copyfile(source / name, target / name)
    for name in ("initialiser.elf", "monitor.elf"):
        shutil.copyfile(board / "elf" / name, target / name)


def build(m40_path):
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "M5.1 pins cover the Apple Silicon QEMU host only")
    require(sha(HERE / "system.xml") == PINS["xml"] and sha(M1_CORE) == PINS["m1_core"],
            "changed XML or M1 policy source")
    m50 = runpy.run_path(str(M50 / "run.py"))
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    m40_info = check_m40(Path(m40_path).resolve(), m40)
    m2 = runpy.run_path(str(M2 / "run.py"))
    archive = m2["ARCHIVE"]
    require(archive.is_file() and sha(archive) == m2["HOSTS"][("Darwin", "arm64")][2],
            "run ./kuzelan m2 setup")
    before = sources()
    evidence_root = ROOT / ".evidence/m51-read"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        work = Path(tmp)
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(work),
                        "microkit-sdk-2.4.0/bin/microkit",
                        "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
                        "microkit-sdk-2.4.0/VERSION"], check=True, timeout=60)
        sdk = work / "microkit-sdk-2.4.0"
        board = sdk / "board/qemu_virt_aarch64/release"
        require(sha(sdk / "bin/microkit") == m50["PINS"]["microkit"]
                and sha(board / "elf/sel4.elf") == m50["PINS"]["kernel"],
                "changed stock SDK input")
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            shutil.copyfile(Path(m40_path).resolve() / "restricted" / name, board / target)
            require(sha(board / target) == m40["DISABLED"][name],
                    f"wrong packaged {target}")
        require(sha(board / "elf/initialiser.elf") == m50["PINS"]["initialiser"]
                and sha(board / "elf/monitor.elf") == m50["PINS"]["monitor"],
                "changed Microkit initialiser or monitor")
        compile_roles(m2, board, work)
        xml = (HERE / "system.xml").read_text()
        clean_dir, clean = build_image(m2, sdk, work, "clean", xml)
        generated = inspect(clean, PRIORITIES)
        require(sha(clean_dir / "loader.img") == PINS["loader.img"]
                and sha(clean_dir / "capdl.json") == PINS["capdl.json"],
                "changed M5.1 clean loader or generated graph")
        payload = m50["kernel_payload"]((board / "elf/sel4.elf").read_bytes(),
                                        (clean_dir / "loader.img").read_bytes())
        require(payload["sha256"] == "0729c269a0619be34bb1a1ed8034c1b14ccdad82705c2e7666e4cb4e2d098bb0",
                "source-built kernel bytes missing from M5.1 loader")
        notify_xml = xml.replace('pd="A" id="1" pp="true" notify="false"',
                                 'pd="A" id="1" pp="true" notify="true"')
        mapped_xml = xml.replace('<program_image path="A.elf" />',
                                 '<program_image path="A.elf" />\n    '
                                 '<map mr="store" vaddr="0x40000000" perms="rw" />', 1)
        require(notify_xml != xml and mapped_xml != xml, "controls not applied")
        notify_dir, notify = build_image(m2, sdk, work, "notify", notify_xml)
        mapped_dir, mapped = build_image(m2, sdk, work, "mapped", mapped_xml)
        rejected = {"notify": must_reject(notify, "unintended CSpace right"),
                    "mapped": must_reject(mapped, "forbidden store mapping")}
        restored_dir, restored = build_image(m2, sdk, work, "restored", xml)
        require(inspect(restored, PRIORITIES) == generated
                and (restored_dir / "loader.img").read_bytes()
                == (clean_dir / "loader.img").read_bytes(),
                "clean restoration differs")
        for name, directory in (("clean", clean_dir), ("notify", notify_dir),
                                ("mapped", mapped_dir), ("restored", restored_dir)):
            save_image(directory, evidence / name, board)
        shutil.copyfile(board / "elf/sel4.elf", evidence / "kernel.elf")
        record = dict(base="b497f807a4e59a18dae1f7598e40e3af99425798",
                      sources=before, m40=m40_info, sdk_archive=sha(archive),
                      builder=sha(sdk / "bin/microkit"), kernel=sha(board / "elf/sel4.elf"),
                      initialiser=sha(board / "elf/initialiser.elf"),
                      monitor=sha(board / "elf/monitor.elf"),
                      kernel_payload=payload, generated=generated,
                      controls=rejected,
                      artifacts={name: {file: sha(evidence / name / file) for file in
                                        ("system.xml", "loader.img", "capdl.json",
                                         "A.elf", "B.elf", "service.elf")}
                                 for name in ("clean", "notify", "mapped", "restored")},
                      live="UNOBSERVED")
        require(sources() == before and m40["sources"]()
                == json.loads((Path(m40_path).resolve() / "manifest.json").read_text())["sources"],
                "source changed during M5.1 build")
        (evidence / "record.json").write_text(json.dumps(record, indent=2) + "\n")
    print("Evidence", evidence.relative_to(ROOT))
    print("M5.1 clean loader", PINS["loader.img"], "generated", generated)
    return evidence


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m5.1", description=__doc__)
    parser.add_argument("action", choices=("build", "all"))
    parser.add_argument("--m40", required=True, help="fresh M4.0 evidence directory")
    args = parser.parse_args()
    evidence = build(args.m40)
    if args.action == "all":
        from read_observe import observe
        observe(evidence, sources, PINS, PRIORITIES)
    else:
        print("M5.1 build only; no live read evidence")


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        sys.exit(f"FAIL M5.1: {exc}")
