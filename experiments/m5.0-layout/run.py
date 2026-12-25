"""Build a stock three-domain Microkit graph and reject its excess platform rights."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import platform
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

from policy import Mismatch, inspect, require

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M2 = ROOT / "experiments/m2-microkit-boot"
XML = HERE / "system.xml"
PINS = {
    "xml": "cb863d93a68afc01a38c7c2076f2f9a00405323eb682ebeef191919e00e54f8b",
    "task": "26f63d8432c8dfbca1deab8281e71fa84ebd53fea78c91d6fd7defcc6eda6b92",
    "loader": "5399d3507addc54bc89daddbcefc84e9dfca8741e180aea3851ed359743fd3a1",
    "capdl": "81a385244969f65c50a8d0a087c696414ff71df5dd4d4b2d7b6ea48354a0b15d",
    "microkit": "c61b78dff4ce25d277e11c524d203e314c0dc1263bda91feef0a8d115a2b4725",
    "kernel": "91f1011a47eb5e37321b21853281052ce2cdec0e91ea9c83d739e2c0f0cfebc8",
    "restricted_kernel": "7b06101bb35513b09444fe5d68a03593306b02b983d3a078b491661d2b46506f",
    "restricted_loader": "796cc461a7da0e9946b0c3818efdbda5ef4f34f372aa1a9889bffe5f8ecb59c4",
    "initialiser": "ec68f4d6e77cd98370298cd23161502d7be54d012033081414f5733beea581ef",
    "monitor": "e5052ba11739c3f6bdc276942cc77ba4387bce2ad7c0a8b719dced0d6a2497cf",
}


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def source_hashes():
    paths = (ROOT / "kuzelan", M2 / "run.py", M2 / "task.rs", HERE / "run.py",
             HERE / "policy.py", HERE / "observe.py", XML,
             ROOT / "experiments/m3-permissions/installed.py",
             ROOT / "experiments/m3-permissions/observer.py",
             ROOT / "experiments/m3-permissions/probe.py",
             ROOT / "tools/verification/qemu_remote.py")
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def build(sdk, m2, directory, xml):
    directory.mkdir()
    (directory / "system.xml").write_text(xml)
    shutil.copyfile(sdk.parent / "task.elf", directory / "task.elf")
    command = [str(sdk / "bin/microkit"), "system.xml", "--board", m2["BOARD"],
               "--config", "release", "-o", "loader.img", "-r", "report.txt",
               "--capdl-json", "capdl.json"]
    result = subprocess.run(command, cwd=directory, env=m2["ENV"], check=True,
                            capture_output=True, text=True, timeout=60)
    (directory / "build.log").write_text(result.stdout + result.stderr)
    return json.loads((directory / "capdl.json").read_text())


def must_reject(spec, expected):
    try:
        inspect(spec)
    except Mismatch as exc:
        require(expected in str(exc), f"wrong rejection: {exc}")
        return str(exc)
    raise Mismatch(f"control was accepted: {expected}")


def kernel_payload(elf, loader):
    """Match the source-built ELF load segment to bytes in this new image."""
    require(elf[:4] == b"\x7fELF" and elf[4:6] == b"\x02\x01",
            "unexpected kernel ELF format")
    table, = struct.unpack_from("<Q", elf, 32)
    entry_size, count = struct.unpack_from("<HH", elf, 54)
    require(entry_size == 56 and count == 2, "unexpected kernel program headers")
    segments = [struct.unpack_from("<II6Q", elf, table + i * entry_size)
                for i in range(count)]
    loads = [entry for entry in segments if entry[0] == 1]
    require(len(loads) == 1, "unexpected kernel load segments")
    _, _, offset, virtual, physical, size, memory, _ = loads[0]
    require((virtual, physical) == (0xffc0000000, 0x60000000)
            and 0 < size <= memory and offset + size <= len(elf),
            "unexpected kernel load region")
    payload = elf[offset:offset + size].ljust(memory, b"\0")
    start = loader.find(payload)
    require(start >= 0 and loader.find(payload, start + 1) < 0,
            "source-built kernel payload absent or ambiguous in M5 loader")
    return dict(offset=start, size=len(payload), sha256=sha256(payload).hexdigest())


def restricted_checks(m40_path):
    """Build a three-user image from a freshly controlled M4.0 kernel input."""
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "restricted local image pins cover Apple Silicon only")
    require(sha(XML) == PINS["xml"], "changed system description")
    m40_path = Path(m40_path).resolve()
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    manifest_path = m40_path / "manifest.json"
    probe_path = m40_path / "probe.json"
    manifest = json.loads(manifest_path.read_text())
    probe = json.loads(probe_path.read_text())
    m40["check_manifest"](manifest, m40_path)
    require(manifest["revision"] == m40["REVISION"]
            and manifest["sources"] == m40["sources"]()
            and probe["build_sha256"] == sha(manifest_path),
            "M4.0 source/build provenance changed")
    require(probe["baseline"]["comparison"]["verdict"] == "PASS"
            and probe["extra"]["comparison"]["verdict"] == "REJECT"
            and probe["restored"]["comparison"]["verdict"] == "PASS"
            and len(probe["grant_controls"]) == 52
            and len(probe["rejected"]) == 95,
            "M4.0 local one-task controls incomplete")
    source = m40_path / "restricted"
    for name, digest in m40["DISABLED"].items():
        require(sha(source / name) == digest
                and manifest["cases"]["restricted"]["sha256"][name] == digest,
                f"restricted source artifact changed: {name}")
    require(probe["baseline"]["kernel_sha256"] == m40["DISABLED"]["kernel.elf"],
            "M4.0 live baseline used another kernel")

    m2 = runpy.run_path(str(M2 / "run.py"))
    _, _, sdk_archive_pin = m2["HOSTS"][("Darwin", "arm64")]
    archive = m2["ARCHIVE"]
    require(archive.is_file() and sha(archive) == sdk_archive_pin,
            "run ./kuzelan m2 setup before M5.0")
    before = source_hashes()
    evidence_root = ROOT / ".evidence/m50-restricted"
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
        require(sha(sdk / "bin/microkit") == PINS["microkit"]
                and sha(board / "elf/sel4.elf") == PINS["kernel"],
                "changed SDK builder or stock input")
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            require((board / target).is_file(), f"SDK missing {target}")
            shutil.copyfile(source / name, board / target)
            require(sha(board / target) == m40["DISABLED"][name],
                    f"packaged {target} differs")
        config = (board / "include/kernel/gen_config.h").read_text()
        require(all(f"/* disabled: {name} */" in config for name in
                    ("CONFIG_AARCH64_USER_CACHE_ENABLE", "CONFIG_EXPORT_PCNT_USER",
                     "CONFIG_EXPORT_PTMR_USER")), "restricted platform flags absent")
        lib = board / "lib"
        m2["run"]("rustc", "--edition", "2024", "--target", m2["TARGET"],
                  "-D", "warnings", "-C", "panic=abort", "-C", "opt-level=s",
                  "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
                  "-l", "static=microkit", M2 / "task.rs", "-o", work / "task.elf",
                  cwd=work)
        require(sha(work / "task.elf") == PINS["task"], "changed role probe ELF")
        xml = XML.read_text()
        clean = build(sdk, m2, work / "clean", xml)
        result = inspect(clean)
        require(sha(work / "clean/capdl.json") == PINS["capdl"],
                "restricted graph differs from checked baseline")
        payload = kernel_payload((board / "elf/sel4.elf").read_bytes(),
                                 (work / "clean/loader.img").read_bytes())
        notify_xml = xml.replace('pd="A" id="1" pp="true" notify="false"',
                                 'pd="A" id="1" pp="true" notify="true"')
        mapped_xml = xml.replace('<program_image path="task.elf" />',
                                 '<program_image path="task.elf" />\n    '
                                 '<map mr="store" vaddr="0x40000000" perms="rw" />', 1)
        require(notify_xml != xml and mapped_xml != xml, "controls not applied")
        notify = must_reject(build(sdk, m2, work / "notify", notify_xml),
                             "unintended CSpace right")
        mapped = must_reject(build(sdk, m2, work / "mapped", mapped_xml),
                             "forbidden store mapping")
        restored = build(sdk, m2, work / "restored", xml)
        require(inspect(restored) == result
                and (work / "restored/loader.img").read_bytes()
                == (work / "clean/loader.img").read_bytes(),
                "restricted restoration differs")
        require(sha(work / "clean/loader.img") == PINS["restricted_loader"]
                and sha(board / "elf/initialiser.elf") == PINS["initialiser"]
                and sha(board / "elf/monitor.elf") == PINS["monitor"]
                and sha(board / "elf/sel4.elf") == PINS["restricted_kernel"],
                "changed restricted image input")
        for source_file, dest_name in ((work / "clean/loader.img", "loader.img"),
                                       (work / "clean/capdl.json", "capdl.json"),
                                       (board / "elf/initialiser.elf", "initialiser.elf"),
                                       (board / "elf/monitor.elf", "monitor.elf"),
                                       (board / "elf/sel4.elf", "kernel.elf"),
                                       (work / "task.elf", "task.elf")):
            shutil.copyfile(source_file, evidence / dest_name)
        for name in ("notify", "mapped", "restored"):
            target = evidence / name
            target.mkdir()
            for source_file, dest_name in ((work / name / "loader.img", "loader.img"),
                                           (work / name / "capdl.json", "capdl.json"),
                                           (work / name / "system.xml", "system.xml"),
                                           (board / "elf/monitor.elf", "monitor.elf"),
                                           (work / "task.elf", "task.elf")):
                shutil.copyfile(source_file, target / dest_name)
        record = dict(base_revision="b497f807a4e59a18dae1f7598e40e3af99425798",
                      sources=before, m40_manifest=sha(manifest_path),
                      m40_probe=sha(probe_path), source_kernel=sha(source / "kernel.elf"),
                      sdk_archive=sha(archive), builder=sha(sdk / "bin/microkit"),
                      qemu_sha256=manifest["qemu_sha256"],
                      initialiser=sha(board / "elf/initialiser.elf"),
                      monitor=sha(board / "elf/monitor.elf"),
                      task=sha(work / "task.elf"),
                      clean=dict(loader=sha(work / "clean/loader.img"),
                                 capdl=sha(work / "clean/capdl.json"),
                                 kernel_payload=payload, generated=result),
                      controls=dict(notification=notify, mapping=mapped,
                                    notify_loader=sha(work / "notify/loader.img"),
                                    notify_capdl=sha(work / "notify/capdl.json"),
                                    mapped_loader=sha(work / "mapped/loader.img"),
                                    mapped_capdl=sha(work / "mapped/capdl.json"),
                                    restored_loader=sha(work / "restored/loader.img")),
                      installed_state="UNOBSERVED", startup="UNOBSERVED",
                      live_read="UNIMPLEMENTED")
        require(source_hashes() == before and m40["sources"]() == manifest["sources"],
                "source changed during restricted image build")
        (evidence / "record.json").write_text(json.dumps(record, indent=2) + "\n")
    print("Evidence", evidence.relative_to(ROOT))
    print("Restricted loader", record["clean"]["loader"], "kernel payload",
          record["clean"]["kernel_payload"]["sha256"])
    print("Controls:", notify, ";", mapped)
    print("PASS M5.0 restricted image packaging; startup and installed state UNOBSERVED")


def all_checks():
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "M5.0 local image pins cover Apple Silicon only")
    require(sha(XML) == PINS["xml"], "changed system description")
    m2 = runpy.run_path(str(M2 / "run.py"))
    _, _, sdk_archive_pin = m2["HOSTS"][("Darwin", "arm64")]
    archive = m2["ARCHIVE"]
    require(archive.is_file() and sha(archive) == sdk_archive_pin,
            "run ./kuzelan m2 setup before M5.0")
    before = source_hashes()
    evidence_root = ROOT / ".evidence/m50-layout"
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
        require(sha(sdk / "bin/microkit") == PINS["microkit"]
                and sha(board / "elf/sel4.elf") == PINS["kernel"],
                "changed SDK builder or stock kernel")
        config = (board / "include/kernel/gen_config.h").read_text()
        require("#define CONFIG_AARCH64_USER_CACHE_ENABLE  1" in config
                and "#define CONFIG_EXPORT_PCNT_USER  1" in config
                and "#define CONFIG_EXPORT_PTMR_USER  1" in config,
                "stock excess control did not match")
        lib = board / "lib"
        m2["run"]("rustc", "--edition", "2024", "--target", m2["TARGET"],
                  "-D", "warnings", "-C", "panic=abort", "-C", "opt-level=s",
                  "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
                  "-l", "static=microkit", M2 / "task.rs", "-o", work / "task.elf",
                  cwd=work)
        require(sha(work / "task.elf") == PINS["task"], "changed role probe ELF")
        xml = XML.read_text()
        clean = build(sdk, m2, work / "clean", xml)
        result = inspect(clean)
        require(sha(work / "clean/loader.img") == PINS["loader"]
                and sha(work / "clean/capdl.json") == PINS["capdl"],
                "changed clean image or generated graph")

        notify_xml = xml.replace('pd="A" id="1" pp="true" notify="false"',
                                 'pd="A" id="1" pp="true" notify="true"')
        require(notify_xml != xml, "notification control not applied")
        notify = build(sdk, m2, work / "notify", notify_xml)
        notify_rejection = must_reject(notify, "unintended CSpace right")

        map_xml = xml.replace('<program_image path="task.elf" />',
                              '<program_image path="task.elf" />\n    '
                              '<map mr="store" vaddr="0x40000000" perms="rw" />', 1)
        require(map_xml != xml, "mapping control not applied")
        mapped = build(sdk, m2, work / "mapped", map_xml)
        map_rejection = must_reject(mapped, "forbidden store mapping")

        wrong_badge = deepcopy(clean)
        a = next(o for o in wrong_badge["objects"] if o["name"] == "cnode_A")
        next(s for s in a["object"]["CNode"]["slots"] if s["slot"] == 75)["cap"]["Endpoint"]["badge"] = (1 << 63) | 4
        badge_rejection = must_reject(wrong_badge, "wrong call badge")

        restored = build(sdk, m2, work / "restored", xml)
        require(inspect(restored) == result and (work / "restored/loader.img").read_bytes()
                == (work / "clean/loader.img").read_bytes()
                and (work / "restored/capdl.json").read_bytes()
                == (work / "clean/capdl.json").read_bytes(), "restoration differs")

        record = dict(base_revision="b497f807a4e59a18dae1f7598e40e3af99425798",
                      sdk_archive=sha(archive), sources=before,
                      sdk=dict(builder=sha(sdk / "bin/microkit"), kernel=sha(board / "elf/sel4.elf"),
                               config=sha(board / "include/kernel/gen_config.h")),
                      artifacts={name: {file: sha(work / name / file) for file in
                                        ("system.xml", "task.elf", "loader.img", "capdl.json")}
                                 for name in ("clean", "notify", "mapped", "restored")},
                      generated=result, controls=dict(notification=notify_rejection,
                                                      mapping=map_rejection, badge=badge_rejection),
                      platform="REJECTED: stock user cache and physical timer exports enabled",
                      installed_state="UNOBSERVED", startup="SOURCE-ORDER ONLY")
        require(source_hashes() == before, "source changed during run")
        (evidence / "record.json").write_text(json.dumps(record, indent=2) + "\n")
    print("Evidence", evidence.relative_to(ROOT))
    print("Generated badges", result["badges"], "store object", result["store_object"])
    print("Controls:", notify_rejection, ";", map_rejection, ";", badge_rejection)
    print("PASS M5.0 generated-graph probe; stock platform REJECTED; installed state UNOBSERVED")


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m5.0", description=__doc__)
    parser.add_argument("action", choices=("all", "restricted", "observe"))
    parser.add_argument("--m40", help="fresh M4.0 evidence directory for restricted")
    parser.add_argument("--record", help="restricted M5.0 image record directory for observe")
    args = parser.parse_args()
    if args.action == "observe":
        require(args.record is not None, "observe requires --record directory")
        from observe import observe
        observe(Path(args.record).resolve(), PINS, source_hashes)
    elif args.action == "restricted":
        require(args.m40 is not None, "restricted requires --m40 evidence directory")
        restricted_checks(args.m40)
    else:
        all_checks()


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        sys.exit(f"FAIL M5.0: {exc}")
