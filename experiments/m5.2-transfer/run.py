"""Build and observe a distinct offered capability on the no-Grant M5 image."""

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
M50 = ROOT / "experiments/m5.0-layout"
M51 = ROOT / "experiments/m5.1-read"
M2 = ROOT / "experiments/m2-microkit-boot"
sys.path.insert(0, str(M50))
sys.path.insert(0, str(M51))
from policy import Mismatch, inspect, require  # noqa: E402


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources(m51):
    result = m51["sources"]()
    for path in (HERE / "run.py", HERE / "transfer_observe.py", HERE / "probe.rs",
                 HERE / "test_transfer.py"):
        result[str(path.relative_to(ROOT))] = sha(path)
    return result


def artifacts(directory):
    return {name: sha(directory / name) for name in
            ("system.xml", "loader.img", "capdl.json", "A.elf", "B.elf",
             "service.elf", "initialiser.elf", "monitor.elf")}


def transfer_source(m40_path):
    """Bind the observed no-Grant case to its pinned kernel branch."""
    path = m40_path / "restricted/kernel_all_pp.c"
    source = path.read_text()
    normal = source[source.rfind("void doNormalTransfer(tcb_t *sender,"):
                    source.rfind("void doFaultTransfer(")]
    transfer = source[source.rfind("static seL4_MessageInfo_t transferCaps("):
                      source.rfind("cte_t *getReceiveSlots(tcb_t *thread,")]
    receive = source[source.rfind("cte_t *getReceiveSlots(tcb_t *thread,"):
                     source.rfind("cap_transfer_t __attribute__((__pure__)) loadCapTransfer(")]
    no_grant = ("} else {\n"
                "        current_extra_caps.excaprefs[0] = ((void *)0);\n"
                "    }")
    require(normal and no_grant in normal
            and normal.index("if (canGrant)")
            < normal.index("lookupExtraCaps(sender, sendBuffer, tag)")
            < normal.index(no_grant)
            < normal.index("tag = transferCaps(tag, endpoint, receiver, receiveBuffer)"),
            "pinned no-Grant branch not found")
    require(transfer and transfer.index("seL4_MessageInfo_set_extraCaps(info, 0)")
            < transfer.index("seL4_MessageInfo_set_capsUnwrapped(info, 0)")
            < transfer.index("getReceiveSlots(receiver, receiveBuffer)")
            < transfer.index("cteInsert(dc_ret.cap, slot, destSlot)"),
            "pinned transfer normalization or installation path differs")
    require(receive and "cnode = luc_ret.cap" in receive
            and "lookupTargetSlot(cnode, ct.ctReceiveIndex, ct.ctReceiveDepth)" in receive
            and "cap_get_capType(slot->cap) != cap_null_cap" in receive,
            "pinned receiver CNode/empty-slot check differs")
    return {"sha256": sha(path), "no_grant_branch": "clears extra-cap reference",
            "transfer": "clears both delivered metadata fields before optional install",
            "receiver": "requires addressed CNode and empty slot"}


def build(m40_path):
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "transfer control pins Apple Silicon QEMU only")
    m51 = runpy.run_path(str(M51 / "run.py"))
    m50 = runpy.run_path(str(M50 / "run.py"))
    m2 = runpy.run_path(str(M2 / "run.py"))
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    before = sources(m51)
    m40_path = Path(m40_path).resolve()
    m40_info = m51["check_m40"](m40_path, m40)
    kernel_transfer = transfer_source(m40_path)
    baseline = m51["build"](m40_path)
    base_record = json.loads((baseline / "record.json").read_text())
    require(base_record["sources"] == m51["sources"]()
            and base_record["m40"] == m40_info
            and base_record["artifacts"]["clean"]["loader.img"]
            == m51["PINS"]["loader.img"],
            "fresh M5.1 source or image pin differs")
    evidence_root = ROOT / ".evidence/m52-transfer"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        work = Path(tmp)
        archive = m2["ARCHIVE"]
        require(archive.is_file()
                and sha(archive) == m2["HOSTS"][("Darwin", "arm64")][2],
                "changed Microkit SDK archive")
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(work),
                        "microkit-sdk-2.4.0/bin/microkit",
                        "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
                        "microkit-sdk-2.4.0/VERSION"], check=True, timeout=60)
        sdk = work / "microkit-sdk-2.4.0"
        board = sdk / "board/qemu_virt_aarch64/release"
        require(sha(sdk / "bin/microkit") == m50["PINS"]["microkit"],
                "Microkit builder differs")
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            shutil.copyfile(m40_path / "restricted" / name, board / target)
            require(sha(board / target) == m40["DISABLED"][name],
                    f"wrong restricted kernel input {name}")
        require(sha(board / "elf/initialiser.elf") == m50["PINS"]["initialiser"]
                and sha(board / "elf/monitor.elf") == m50["PINS"]["monitor"],
                "setup ELF differs")
        lib = board / "lib"
        common = ("--edition", "2024", "--target", m2["TARGET"], "-D", "warnings",
                  "-C", "panic=abort", "-C", "opt-level=s",
                  "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
                  "-l", "static=microkit")
        m2["run"]("rustc", *common, HERE / "probe.rs", "-o", work / "A.elf",
                  cwd=work)
        shutil.copyfile(baseline / "clean/B.elf", work / "B.elf")
        shutil.copyfile(baseline / "clean/service.elf", work / "service.elf")
        xml = (M51 / "system.xml").read_text()
        variant_dir, variant_spec = m51["build_image"](m2, sdk, work, "variant", xml)
        clean_graph = json.loads((baseline / "clean/capdl.json").read_text())
        require(inspect(variant_spec, m51["PRIORITIES"])
                == base_record["generated"],
                "A source-only variant changed generated authority policy")
        require(sha(variant_dir / "A.elf") != m51["PINS"]["A.elf"]
                and sha(variant_dir / "B.elf") == m51["PINS"]["B.elf"]
                and sha(variant_dir / "service.elf") == m51["PINS"]["service.elf"],
                "wrong role ELF changed")
        payload = m50["kernel_payload"]((board / "elf/sel4.elf").read_bytes(),
                                        (variant_dir / "loader.img").read_bytes())
        require(payload["sha256"] == base_record["kernel_payload"]["sha256"],
                "variant kernel load bytes differ")
        shutil.copyfile(baseline / "clean/A.elf", work / "A.elf")
        require(sha(work / "A.elf") == m51["PINS"]["A.elf"],
                "restored A ELF differs from pinned clean A")
        restored_dir, restored_spec = m51["build_image"](m2, sdk, work,
                                                           "restored", xml)
        require(restored_spec == clean_graph
                and (restored_dir / "loader.img").read_bytes()
                == (baseline / "clean/loader.img").read_bytes(),
                f"clean restoration differs: spec={restored_spec == clean_graph} "
                f"loader={sha(restored_dir / 'loader.img')} "
                f"baseline={sha(baseline / 'clean/loader.img')}")
        m51["save_image"](variant_dir, evidence / "variant", board)
        m51["save_image"](restored_dir, evidence / "restored", board)
        shutil.copyfile(board / "elf/sel4.elf", evidence / "kernel.elf")
    require(sources(m51) == before, "source changed during build")
    record = dict(base_revision="624bae6c46c6fc7ce706c349201a8c2e715da268",
                  sources=before, baseline_record_path=str(baseline),
                  baseline_record_sha256=sha(baseline / "record.json"),
                  m40=m40_info, m40_path=str(m40_path),
                  kernel_transfer_source=kernel_transfer,
                  sdk_archive=sha(archive),
                  builder=m50["PINS"]["microkit"],
                  kernel=sha(evidence / "kernel.elf"),
                  kernel_payload=payload,
                  baseline_artifacts={**base_record["artifacts"]["clean"],
                                      "initialiser.elf": base_record["initialiser"],
                                      "monitor.elf": base_record["monitor"]},
                  images={name: artifacts(evidence / name)
                          for name in ("variant", "restored")},
                  status="BUILT; LIVE NO-GRANT OBSERVATION OPEN")
    (evidence / "build.json").write_text(json.dumps(record, indent=2) + "\n")
    return evidence


def verify(evidence, record):
    m51 = runpy.run_path(str(M51 / "run.py"))
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    m2 = runpy.run_path(str(M2 / "run.py"))
    require(sources(m51) == record["sources"], "source changed after build")
    require(sha(evidence / "kernel.elf") == record["kernel"], "kernel changed")
    require(m51["check_m40"](Path(record["m40_path"]), m40) == record["m40"],
            "M4.0 source-kernel input changed")
    require(sha(m2["ARCHIVE"]) == record["sdk_archive"]
            == m2["HOSTS"][("Darwin", "arm64")][2],
            "Microkit SDK archive changed")
    for name, hashes in record["images"].items():
        require(artifacts(evidence / name) == hashes,
                f"{name}: image artifact changed")
    require(record["images"]["restored"] == record["baseline_artifacts"],
            "restored image differs from clean")
    baseline = Path(record["baseline_record_path"])
    require(sha(baseline / "record.json") == record["baseline_record_sha256"],
            "baseline record changed")
    base = json.loads((baseline / "record.json").read_text())
    require(base["sources"] == m51["sources"]()
            and {name: sha(baseline / "clean" / name)
                 for name in base["artifacts"]["clean"]} == base["artifacts"]["clean"]
            and sha(baseline / "clean/initialiser.elf") == base["initialiser"]
            and sha(baseline / "clean/monitor.elf") == base["monitor"],
            "baseline clean image or setup ELF changed")
    require(transfer_source(Path(record["m40_path"]))
            == record["kernel_transfer_source"],
            "pinned kernel transfer source changed")
    return m51, baseline


def observe(evidence):
    from transfer_observe import trial, validate
    from read_observe import ROLES, history
    record_path = evidence / "build.json"
    record_sha = sha(record_path)
    record = json.loads(record_path.read_text())
    m51, baseline = verify(evidence, record)
    qemu_sha = record["m40"]["qemu"]
    # M5.0's capture is imported by path to avoid shadowing this module.
    m50_observe = runpy.run_path(str(M50 / "observe.py"))
    clean = m50_observe["capture"](baseline / "clean", qemu_sha,
                                   m51["PRIORITIES"], ROLES)
    changed = m50_observe["capture"](evidence / "variant", qemu_sha,
                                     m51["PRIORITIES"], ROLES)
    require(changed["installed"] == clean["installed"],
            "variant installed authority differs before call")
    live = trial(evidence / "variant", qemu_sha, changed["installed"])
    verdict = validate(live, changed["installed"])
    clean_history = history(baseline / "clean", qemu_sha,
                            clean["installed"], m51["PRIORITIES"])
    restored = m50_observe["capture"](evidence / "restored", qemu_sha,
                                      m51["PRIORITIES"], ROLES)
    require(restored["installed"] == clean["installed"],
            "restored installed authority differs")
    restored_history = history(evidence / "restored", qemu_sha,
                               restored["installed"], m51["PRIORITIES"])
    require(clean_history == restored_history,
            "restored ordinary A0/B0/A2 history changed")
    verify(evidence, record)
    require(sha(record_path) == record_sha, "build record changed during observation")
    result = dict(build_sha256=record_sha, verdict=verdict,
                  variant=changed, live=live, clean=clean,
                  clean_history=clean_history,
                  restored=restored, restored_history=restored_history,
                  status="LOCAL DISTINCT NO-GRANT CONTROL; POSITIVE TRANSFER OPEN")
    (evidence / "observe.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--m40", help="fresh M4.0 record directory for all")
    args = parser.parse_args()
    subprocess.run([sys.executable, "-B", "-m", "unittest", "-v",
                    "test_transfer"], cwd=HERE, check=True, timeout=60)
    if args.action == "check":
        print("PASS offline distinct-cap validation; live gate not run")
        return
    if not args.m40:
        parser.error("all requires --m40")
    evidence = build(args.m40)
    record_sha = sha(evidence / "build.json")
    result = observe(evidence)
    print(result["verdict"])
    print("PRIVATE M5.2 transfer result", evidence)
    print("build SHA-256", record_sha, "observation SHA-256", sha(evidence / "observe.json"))


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M5.2 transfer: {exc}")
