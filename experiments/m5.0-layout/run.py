"""Build a stock three-domain Microkit graph and reject its excess platform rights."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import platform
from pathlib import Path
import runpy
import shutil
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
}


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def source_hashes():
    paths = (ROOT / "kuzelan", M2 / "run.py", M2 / "task.rs", HERE / "run.py",
             HERE / "policy.py", XML)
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

        record = dict(base_revision="c66246aba95f5bb17c32cfd42f0155c442f1c88d",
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
    parser.add_argument("action", choices=("all",))
    parser.parse_args()
    all_checks()


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        sys.exit(f"FAIL M5.0: {exc}")
