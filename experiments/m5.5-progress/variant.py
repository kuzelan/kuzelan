"""Build a disposable B-delay image from the pinned M5.1 components."""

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
M51 = HERE.parent / "m5.1-read"
sys.path.insert(0, str(M50))
from policy import inspect, require  # noqa: E402

PINNED_M51_SOURCE = "363eecb04a0623de55f7ed90f17b2f5f0f90f9b34046915e5322a5bb6873170b"
PINNED_B_SOURCE = "51509d356d9103c57f1020d3402619c3e590b60e712b8aa10ff904917ee69009"
PINNED_B_ELF = "b799ea80ae5c20cdc3791ad1e1f7321da08fe210e34c8295731692632ff93378"
PINNED_LOADER = "cdc8e3a76167b63719e5c1b9cac77f77b159438036e2dd69c67d5581ff80089c"
PINNED_CAPDL = "91e2a3ea4bbda96f5a1c296ea1fb022f8ffb4076aeaa599e159a551c7c305fa4"
BEFORE = """    #[cfg(role_b)]
    {
        record(0, 1, 0);
"""
AFTER = """    #[cfg(role_b)]
    {
        // The first B0 blocks B so the initialiser can release A. The
        // measured second B0 follows the first reply without extra delay.
        record(0, 1, 0);
        record(8, 1, 0);
"""


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def find_m40(m51_record):
    expected = m51_record["m40"]
    matches = [path for path in (ROOT / ".evidence/m40-build").iterdir()
               if path.is_dir() and (path / "manifest.json").is_file()
               and sha(path / "manifest.json") == expected["manifest"]]
    require(len(matches) == 1, "matching pinned M4.0 input missing or ambiguous")
    require(sha(matches[0] / "probe.json") == expected["probe"],
            "pinned M4.0 probe changed")
    return matches[0]


def source_hashes():
    paths = {HERE / "run.py", HERE / "progress.py", HERE / "variant.py",
             HERE / "test_progress.py"}
    for script in (M51 / "run.py", ROOT / "experiments/m4.0-platform/run.py"):
        paths.update(ROOT / name for name in runpy.run_path(str(script))["sources"]())
    return {str(path.relative_to(ROOT)): sha(path) for path in sorted(paths)}


def verify_inputs(evidence, build_record, m51_path):
    """Recheck the complete pinned inputs before and after both live trials."""
    evidence, m51_path = Path(evidence), Path(m51_path)
    require(json.loads((evidence / "build.json").read_text()) == build_record,
            "M5.5 build record changed")
    require(source_hashes() == build_record["sources"], "M5.5 source identity changed")
    require(sha(evidence / "kernel.elf") == build_record["kernel"],
            "M5.5 kernel changed")
    require(sha(evidence / "client_b.rs") == build_record["generated_B_source_sha256"]
            == PINNED_B_SOURCE, "generated B source changed")
    for name, artifacts in build_record["artifacts"].items():
        require(all(sha(evidence / name / file) == digest for file, digest in artifacts.items()),
                f"{name}: M5.5 image changed")
    require(build_record["artifacts"]["clean"] == build_record["artifacts"]["restored"],
            "M5.5 clean restoration differs")
    clean = build_record["artifacts"]["clean"]
    require(clean["B.elf"] == PINNED_B_ELF and clean["loader.img"] == PINNED_LOADER
            and clean["capdl.json"] == PINNED_CAPDL,
            "M5.5 B, loader or capDL pin changed")

    original = json.loads((m51_path / "record.json").read_text())
    prior = json.loads((m51_path / "observe.json").read_text())
    m51 = runpy.run_path(str(M51 / "run.py"))
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    m2 = runpy.run_path(str(ROOT / "experiments/m2-microkit-boot/run.py"))
    m50 = runpy.run_path(str(M50 / "run.py"))
    require(sha(m51_path / "record.json") == build_record["m51_record_sha256"]
            and sha(m51_path / "observe.json") == build_record["m51_observe_sha256"]
            and prior["record_sha256"] == build_record["m51_record_sha256"]
            and original["sources"] == m51["sources"]()
            and original["artifacts"]["clean"]["loader.img"] == m51["PINS"]["loader.img"]
            and sha(M51 / "client.rs") == PINNED_M51_SOURCE
            and sha(m51_path / "kernel.elf") == original["kernel"] == build_record["kernel"]
            and original["kernel_payload"] == build_record["kernel_payload"],
            "M5.1 image or source pin changed")
    for name, artifacts in original["artifacts"].items():
        require(all(sha(m51_path / name / file) == digest for file, digest in artifacts.items()),
                f"{name}: M5.1 artifact changed")
    require(clean["A.elf"] == original["artifacts"]["clean"]["A.elf"]
            and clean["service.elf"] == original["artifacts"]["clean"]["service.elf"]
            and clean["initialiser.elf"] == original["initialiser"]
            and clean["monitor.elf"] == original["monitor"],
            "M5.1 role or setup ELF changed")
    m40_path = ROOT / build_record["m40_path"]
    require(find_m40(original) == m40_path
            and m51["check_m40"](m40_path, m40) == build_record["m40"],
            "M4.0 source-kernel pin changed")
    archive = m2["ARCHIVE"]
    require(sha(archive) == build_record["sdk_archive"]
            == m2["HOSTS"][("Darwin", "arm64")][2]
            and build_record["builder"] == m50["PINS"]["microkit"],
            "M5.5 SDK or builder pin changed")
    from observe import qemu_command
    qemu_command(build_record["m40"]["qemu"])


def build(m51_path, evidence):
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "M5.5 pins cover the Apple Silicon QEMU host only")
    original = json.loads((m51_path / "record.json").read_text())
    prior = json.loads((m51_path / "observe.json").read_text())
    m51 = runpy.run_path(str(M51 / "run.py"))
    m50 = runpy.run_path(str(M50 / "run.py"))
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    m2 = runpy.run_path(str(ROOT / "experiments/m2-microkit-boot/run.py"))
    require(original["sources"] == m51["sources"]()
            and original["artifacts"]["clean"]["loader.img"] == m51["PINS"]["loader.img"]
            and prior["record_sha256"] == sha(m51_path / "record.json")
            and original["kernel"] == sha(m51_path / "kernel.elf"),
            "M5.1 image or source identity changed")
    require(sha(M51 / "client.rs") == PINNED_M51_SOURCE,
            "M5.1 client source changed before B variant")
    for name, artifacts in original["artifacts"].items():
        require(all(sha(m51_path / name / file) == digest for file, digest in artifacts.items()),
                f"{name}: M5.1 artifact changed")
    m40_path = find_m40(original)
    m51["check_m40"](m40_path, m40)
    archive = m2["ARCHIVE"]
    require(archive.is_file() and sha(archive) == m2["HOSTS"][("Darwin", "arm64")][2],
            "run ./kuzelan m2 setup")
    before = source_hashes()
    with tempfile.TemporaryDirectory(dir=evidence) as temp:
        work = Path(temp)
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
            shutil.copyfile(m40_path / "restricted" / name, board / target)
            require(sha(board / target) == m40["DISABLED"][name],
                    f"wrong packaged {target}")
        require(sha(board / "elf/initialiser.elf") == original["initialiser"]
                and sha(board / "elf/monitor.elf") == original["monitor"],
                "changed Microkit setup ELFs")
        shutil.copyfile(m51_path / "clean/A.elf", work / "A.elf")
        shutil.copyfile(m51_path / "clean/service.elf", work / "service.elf")
        client = (M51 / "client.rs").read_text()
        require(client.count(BEFORE) == 1, "B delay insertion point changed")
        generated_client = work / "client_b.rs"
        generated_client.write_text(client.replace(BEFORE, AFTER))
        require(sha(generated_client) == PINNED_B_SOURCE,
                "generated B source differs from reviewed two-call variant")
        shutil.copyfile(generated_client, evidence / "client_b.rs")
        lib = board / "lib"
        common = ("--edition", "2024", "--target", m2["TARGET"], "-D", "warnings",
                  "-C", "panic=abort", "-C", "opt-level=s",
                  "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
                  "-l", "static=microkit")
        m2["run"]("rustc", *common, "--cfg", "role_b", generated_client,
                  "-o", work / "B.elf", cwd=work)
        require(sha(work / "A.elf") == original["artifacts"]["clean"]["A.elf"]
                and sha(work / "service.elf") == original["artifacts"]["clean"]["service.elf"]
                and sha(work / "B.elf") == PINNED_B_ELF
                and sha(work / "B.elf") != original["artifacts"]["clean"]["B.elf"],
                "variant roles not isolated to B")
        xml = (M51 / "system.xml").read_text()
        mapped_xml = xml.replace('<program_image path="A.elf" />',
                                 '<program_image path="A.elf" />\n    '
                                 '<map mr="store" vaddr="0x40000000" perms="rw" />', 1)
        require(mapped_xml != xml, "mapped control not applied")
        clean_dir, clean = m51["build_image"](m2, sdk, work, "clean", xml)
        mapped_dir, mapped = m51["build_image"](m2, sdk, work, "mapped", mapped_xml)
        restored_dir, restored = m51["build_image"](m2, sdk, work, "restored", xml)
        generated = inspect(clean, m51["PRIORITIES"])
        require(sha(clean_dir / "loader.img") == PINNED_LOADER
                and sha(clean_dir / "capdl.json") == PINNED_CAPDL,
                "variant loader or generated graph changed")
        rejection = m51["must_reject"](mapped, "forbidden store mapping")
        require(inspect(restored, m51["PRIORITIES"]) == generated
                and (clean_dir / "loader.img").read_bytes()
                == (restored_dir / "loader.img").read_bytes(),
                "variant restoration differs")
        payload = m50["kernel_payload"]((board / "elf/sel4.elf").read_bytes(),
                                        (clean_dir / "loader.img").read_bytes())
        require(payload["sha256"] == original["kernel_payload"]["sha256"],
                "restricted source kernel bytes missing from variant loader")
        for name, directory in (("clean", clean_dir), ("mapped", mapped_dir),
                                ("restored", restored_dir)):
            m51["save_image"](directory, evidence / name, board)
        shutil.copyfile(board / "elf/sel4.elf", evidence / "kernel.elf")
        result = dict(m51_record_sha256=sha(m51_path / "record.json"),
                      m51_observe_sha256=sha(m51_path / "observe.json"),
                      m40_path=str(m40_path.relative_to(ROOT)), m40=original["m40"],
                      sdk_archive=sha(archive), builder=sha(sdk / "bin/microkit"),
                      kernel=sha(evidence / "kernel.elf"),
                      kernel_payload=payload, generated=generated,
                      generated_rejection=rejection,
                      generated_B_source_sha256=sha(evidence / "client_b.rs"),
                      sources=before,
                      artifacts={name: {file: sha(evidence / name / file) for file in
                                       ("system.xml", "loader.img", "capdl.json",
                                        "A.elf", "B.elf", "service.elf",
                                        "initialiser.elf", "monitor.elf")}
                                 for name in ("clean", "mapped", "restored")})
    require(source_hashes() == before, "source changed during M5.5 build")
    (evidence / "build.json").write_text(json.dumps(result, indent=2) + "\n")
    return result
