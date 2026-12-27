"""Build a disposable continuous-A-spin image from pinned M5.1 inputs."""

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
M50 = ROOT / "experiments/m5.0-layout"
M51 = ROOT / "experiments/m5.1-read"
M2 = ROOT / "experiments/m2-microkit-boot"
M40 = ROOT / "experiments/m4.0-platform"
sys.path.insert(0, str(M50))
from policy import Mismatch, inspect, require  # noqa: E402

IMAGES = ("clean", "mapped", "restored", "stress", "stress_mapped",
          "stress_restored")
ARTIFACTS = ("system.xml", "loader.img", "capdl.json", "A.elf", "B.elf",
             "service.elf", "initialiser.elf", "monitor.elf")
STRESS_ANCHOR = "    let context = Context {\n"
STRESS_CALL = ("    if channel == 4 && slot == Some(2) {\n"
               "        stress_delay();\n"
               "    }\n")
M1_INCLUDE = 'include!("../m1-verified-read/src/core.rs");'


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources():
    paths = [HERE / "run.py", HERE / "build.py", HERE / "client.rs",
             HERE / "observe.py", HERE / "icount.c", HERE / "test_timer_bracket.py",
             HERE / "service_stress_delay.rs"]
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def stress_service_source():
    base = (M51 / "service.rs").read_text()
    require(base.count(STRESS_ANCHOR) == 1 and base.count(M1_INCLUDE) == 1,
            "M5.1 service insertion point changed")
    core = (M51 / "../m1-verified-read/src/core.rs").resolve()
    return (base.replace(M1_INCLUDE, f'include!("{core}");')
            .replace(STRESS_ANCHOR, STRESS_CALL + STRESS_ANCHOR)
            + "\n" + (HERE / "service_stress_delay.rs").read_text())


def source_record(path, m40_path):
    path, m40_path = Path(path).resolve(), Path(m40_path).resolve()
    record_path, observed_path = path / "record.json", path / "observe.json"
    record = json.loads(record_path.read_text())
    observed = json.loads(observed_path.read_text())
    m51 = runpy.run_path(str(M51 / "run.py"))
    m40 = runpy.run_path(str(M40 / "run.py"))
    require(record["sources"] == m51["sources"]()
            and record["artifacts"]["clean"]["loader.img"] == m51["PINS"]["loader.img"],
            "M5.1 source or clean loader pin changed")
    require(observed["record_sha256"] == sha(record_path),
            "M5.1 observation belongs to another record")
    require(sha(path / "kernel.elf") == record["kernel"],
            "M5.1 kernel artifact changed")
    require(all(sha(path / name / file) == digest
                for name, artifacts in record["artifacts"].items()
                for file, digest in artifacts.items()),
            "M5.1 image artifact changed")
    require(all(sha(path / name / f"{role}.elf") == record[role]
                for name in record["artifacts"]
                for role in ("initialiser", "monitor")),
            "M5.1 setup ELF changed")
    require(sha(m40_path / "manifest.json") == record["m40"]["manifest"]
            and sha(m40_path / "probe.json") == record["m40"]["probe"],
            "wrong M4.0 source-build record")
    require(m51["check_m40"](m40_path, m40) == record["m40"],
            "M4.0 source/kernel controls changed")
    config = json.loads((m40_path / "restricted/gen_config.json").read_text())
    require(config["TIMER_FREQUENCY"] == "62500000",
            "restricted kernel timer frequency changed")
    return record, m51, m40


def build(m51_path, m40_path, sdk_archive, rustup_home, cargo_home, evidence):
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "continuous trial pins cover Apple Silicon QEMU only")
    m51_path, m40_path = Path(m51_path).resolve(), Path(m40_path).resolve()
    evidence = Path(evidence).resolve()
    record, m51, m40 = source_record(m51_path, m40_path)
    m50 = runpy.run_path(str(M50 / "run.py"))
    m2 = runpy.run_path(str(M2 / "run.py"))
    archive = Path(sdk_archive).resolve() if sdk_archive else m2["ARCHIVE"]
    require(archive.is_file() and sha(archive) == record["sdk_archive"],
            "pinned Microkit SDK archive missing or changed")
    rustup_home = Path(rustup_home).resolve() if rustup_home else ROOT / ".tools/rustup"
    cargo_home = Path(cargo_home).resolve() if cargo_home else ROOT / ".tools/cargo"
    env = dict(m2["ENV"])
    env.update(RUSTUP_HOME=str(rustup_home), CARGO_HOME=str(cargo_home),
               RUSTUP_TOOLCHAIN=m2["RUST"])
    rustc = subprocess.run(["rustc", "--version"], env=env, check=True,
                           capture_output=True, text=True, timeout=20).stdout.strip()
    require(rustc == "rustc 1.100.1 (20ddd0171 2026-11-25)",
            "wrong Rust compiler")
    before = sources()
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        work = Path(tmp)
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(work),
                        "microkit-sdk-2.4.0/bin/microkit",
                        "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
                        "microkit-sdk-2.4.0/VERSION"], check=True, timeout=60)
        sdk = work / "microkit-sdk-2.4.0"
        board = sdk / "board/qemu_virt_aarch64/release"
        require(sha(sdk / "bin/microkit") == record["builder"]
                == m50["PINS"]["microkit"]
                and sha(board / "elf/sel4.elf") == m50["PINS"]["kernel"],
                "stock SDK input changed")
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            shutil.copyfile(m40_path / "restricted" / name, board / target)
            require(sha(board / target) == m40["DISABLED"][name],
                    f"wrong packaged {target}")
        require(sha(board / "elf/initialiser.elf") == record["initialiser"]
                and sha(board / "elf/monitor.elf") == record["monitor"],
                "Microkit setup ELF changed")
        lib = board / "lib"
        common = ("--edition", "2024", "--target", m2["TARGET"], "-D", "warnings",
                  "-C", "panic=abort", "-C", "opt-level=s",
                  "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
                  "-l", "static=microkit")
        for role, cfg in (("A.elf", "role_a"), ("B.elf", "role_b")):
            subprocess.run(["rustc", *common, "--cfg", cfg, str(HERE / "client.rs"),
                            "-o", str(work / role)], cwd=work, env=env,
                           check=True, capture_output=True, text=True, timeout=60)
        shutil.copyfile(m51_path / "clean/service.elf", work / "service.elf")
        require(sha(work / "service.elf") == record["artifacts"]["clean"]["service.elf"],
                "service ELF changed")
        xml = (M51 / "system.xml").read_text()
        mapped_xml = xml.replace('<program_image path="A.elf" />',
                                 '<program_image path="A.elf" />\n    '
                                 '<map mr="store" vaddr="0x40000000" perms="rw" />', 1)
        require(mapped_xml != xml, "store-alias control not applied")
        clean, clean_spec = m51["build_image"](m2, sdk, work, "clean", xml)
        mapped, mapped_spec = m51["build_image"](m2, sdk, work, "mapped", mapped_xml)
        restored, restored_spec = m51["build_image"](m2, sdk, work, "restored", xml)
        generated = inspect(clean_spec, m51["PRIORITIES"])
        rejection = m51["must_reject"](mapped_spec, "forbidden store mapping")
        require(inspect(restored_spec, m51["PRIORITIES"]) == generated
                and (clean / "loader.img").read_bytes()
                == (restored / "loader.img").read_bytes(),
                "clean restoration differs")
        stress_source = evidence / "stress_service.rs"
        stress_source.write_text(stress_service_source())
        subprocess.run(["rustc", *common, str(stress_source),
                        "-o", str(work / "service.elf")],
                       cwd=work, env=env, check=True, capture_output=True,
                       text=True, timeout=60)
        require(sha(work / "service.elf") != record["artifacts"]["clean"]["service.elf"],
                "stress service binary did not change")
        stress, stress_spec = m51["build_image"](m2, sdk, work, "stress", xml)
        stress_mapped, stress_mapped_spec = m51["build_image"](
            m2, sdk, work, "stress_mapped", mapped_xml)
        stress_restored, stress_restored_spec = m51["build_image"](
            m2, sdk, work, "stress_restored", xml)
        require(inspect(stress_spec, m51["PRIORITIES"]) == generated
                and inspect(stress_restored_spec, m51["PRIORITIES"]) == generated,
                "stress variant changed generated authority")
        stress_rejection = m51["must_reject"](
            stress_mapped_spec, "forbidden store mapping")
        require((stress / "loader.img").read_bytes()
                == (stress_restored / "loader.img").read_bytes(),
                "stress restoration differs")
        for name in ("A.elf", "B.elf"):
            require(sha(stress / name) == sha(clean / name),
                    f"stress variant changed {name}")
        stress_payload = m50["kernel_payload"](
            (board / "elf/sel4.elf").read_bytes(), (stress / "loader.img").read_bytes())
        require(stress_payload == record["kernel_payload"],
                "restricted kernel load bytes missing from stress variant")
        payload = m50["kernel_payload"]((board / "elf/sel4.elf").read_bytes(),
                                        (clean / "loader.img").read_bytes())
        require(payload["sha256"] == record["kernel_payload"]["sha256"],
                "restricted kernel load bytes missing from variant")
        for name, path in (("clean", clean), ("mapped", mapped),
                           ("restored", restored), ("stress", stress),
                           ("stress_mapped", stress_mapped),
                           ("stress_restored", stress_restored)):
            m51["save_image"](path, evidence / name, board)
        shutil.copyfile(board / "elf/sel4.elf", evidence / "kernel.elf")
    require(before == sources(), "continuous trial source changed during build")
    build_record = dict(sources=before, m51_record_sha256=sha(m51_path / "record.json"),
                        m51_observe_sha256=sha(m51_path / "observe.json"),
                        m40_manifest_sha256=sha(m40_path / "manifest.json"),
                        m40_probe_sha256=sha(m40_path / "probe.json"),
                        sdk_archive_sha256=sha(archive),
                        rustc=rustc, kernel_sha256=sha(evidence / "kernel.elf"),
                        kernel_payload=payload, timer_frequency=62_500_000,
                        qemu_sha256=record["m40"]["qemu"],
                        generated=generated, generated_rejection=rejection,
                        stress_generated_rejection=stress_rejection,
                        stress_source_sha256=sha(evidence / "stress_service.rs"),
                        artifacts={name: {file: sha(evidence / name / file)
                                          for file in ARTIFACTS}
                                   for name in IMAGES})
    (evidence / "build.json").write_text(json.dumps(build_record, indent=2) + "\n")
    return build_record


def verify(evidence, build_record, m51_path, m40_path, sdk_archive):
    evidence = Path(evidence).resolve()
    record, _, _ = source_record(m51_path, m40_path)
    require(json.loads((evidence / "build.json").read_text()) == build_record,
            "continuous build record changed")
    require(sources() == build_record["sources"]
            and sha(Path(m51_path) / "record.json") == build_record["m51_record_sha256"]
            and sha(Path(m51_path) / "observe.json") == build_record["m51_observe_sha256"],
            "source or input record changed")
    require(sha(evidence / "kernel.elf") == build_record["kernel_sha256"] == record["kernel"],
            "kernel changed")
    require(all(sha(evidence / name / file) == digest
                for name, artifacts in build_record["artifacts"].items()
                for file, digest in artifacts.items()),
            "continuous image artifact changed")
    require(build_record["artifacts"]["clean"] == build_record["artifacts"]["restored"],
            "continuous restored image changed")
    require(build_record["artifacts"]["stress"]
            == build_record["artifacts"]["stress_restored"],
            "stress restored image changed")
    require((evidence / "stress_service.rs").read_text() == stress_service_source()
            and sha(evidence / "stress_service.rs") == build_record["stress_source_sha256"],
            "stress service source changed")
    require(sha(sdk_archive) == build_record["sdk_archive_sha256"],
            "SDK archive changed")
