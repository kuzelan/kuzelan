"""Build pinned M5.2 adversarial protected-call variants."""

import argparse
from hashlib import sha256
import json
import os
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
sys.path.insert(0, str(M50))
sys.path.insert(0, str(M51))
from policy import Mismatch, inspect, require  # noqa: E402

CASES = ("forged_b0", "forged_b2", "wrong_a1", "wrong_a3",
         "absent_a0", "absent_a2", "mismatch_a0", "mismatch_a2", "bad_label",
         "no_word", "two_words", "high_bits", "extra_cap", "unwrapped_cap",
         "offered_unwrapped")
SERVICE_CFG = {"absent_a0": "grant_absent_a0",
               "absent_a2": "grant_absent_a2",
               "mismatch_a0": "grant_mismatch_a0",
               "mismatch_a2": "grant_mismatch_a2"}
# (loader, A ELF, service ELF, capDL). B, initialiser and monitor use the
# separately pinned M5.1 and M5.0 artifacts.
PINS = {
    "forged_b0": ("0e57e54efe0cb45a64734e9e6abc78ef2b114212a8a32c16211a84b9f16ebd66", "2239be613d71b077be92219d26741262b0f49d448bdcbc87ac0deb28ec83403e", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "forged_b2": ("4e9b939f1a7bec2e363737af8c7eac68a5d5358363ca317c2b18c1a56c98c552", "92acd4d1c677ebd05a470921b19ecf36f3d29270c7559997c12c90e769839a29", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "wrong_a1": ("763c3cae82651bc19378d356ba8ad8b06f3d458d88be91472495130fb17ee207", "40a5cdb8424e69bacef09a2b8b3b28ef494b302105eea64bcaf8e7fbe79401b1", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "wrong_a3": ("ad9a1ad5477ec0aa1a0e68d8d7e4cb29e82cf46d141fe3a6edc6a7cfb3e24088", "f40924a8429183625c21d58de906146d9833d0782b594b35cbc233c90e0e7e0d", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "absent_a0": ("91a27ba355f1fc1639d601c0ef79edab37eb7292261070a95de04ebefda0350a", "3ec580e52d5aede3fb10498cc24e38d845ef6b72bfd765ebce7d0fceef4ac590", "41671dda960c2283425cf3b1557bd5e3cd862893b607969a6120e2266a8a1b83", "478a143ad758f3f6f39d70eda16989a868bf29ada2de706f2d6d5cb7588b7e80"),
    "absent_a2": ("420694a8b97aec407812ff93abb87654e7bcfd112815b9b6553a5db51f8992d9", "c52733842576b7e99d62a7ab864cca0928aa5583a7a85d6440d53ef10e442745", "cdcab87afe034ffd0723f208304a0d231e36252456492793f70da3d9df6c29a6", "de7ce88fc74bf5efa84fea5613763facdbd31af39cf737b4e6b7121e22a36d93"),
    "mismatch_a0": ("1b57ca2e6dc0f882f87b355af4fac4fd9e6f3ac216dadb2884d267f947e88a65", "3ec580e52d5aede3fb10498cc24e38d845ef6b72bfd765ebce7d0fceef4ac590", "1299571511e2e30520c0a377a9459235e1536290b1f04e699d776cab6de0d66b", "9534fa8c6648adc3ea6e02e00f7ba3a76ad7a753ee939eb60983a2388e61242f"),
    "mismatch_a2": ("de173b8102ed014b031089ace3394a90586eb64c25640601dee4330760c418b4", "c52733842576b7e99d62a7ab864cca0928aa5583a7a85d6440d53ef10e442745", "c4088a759fc39a08d73aba3fbf0d645323908d011d111aa7f7e66be8df416d0b", "9534fa8c6648adc3ea6e02e00f7ba3a76ad7a753ee939eb60983a2388e61242f"),
    "bad_label": ("7cc8d1b78df0855d89742315dcf36980f5037406911e61c11a83c41537c4a704", "57cb612bc9170bc282f77b0445afb0726a083ae3133c864abde03ba4eb43a18d", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "no_word": ("a17d310656767e6981e0f0d1dbd917b796e868f998938f15416efddf876bd83b", "fac3906411b7c322bcbfd7ccc26bfeff58439e2d355176f09d80862cc5ff1ccc", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "two_words": ("6069eb299f8ace0fc0a063bf6283ea0d9faf1102e561d1d93174bf9898b5818b", "6f975f2e3f3159622266f9a189b6cb0cb8806e43649e9e957ac36c0e465553ce", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "high_bits": ("7e972d1e2e7b9cb65de89c5a793663773573b87b0b6ab4ce595d6633f9fa6898", "124774258540585c8fddae558c25eec6a3eb5f9c68a599c9e179d7c46c465482", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "extra_cap": ("82f63358756610a3552da8062f8d7a394b546d91e2166d6453f4792738afb240", "1c5d17f47da352d935a6ef96a4ee0d663c4928b0e7015828b8d35f9cfb0044e2", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "bbc43b9d62bb261db7e0bf9a80dbe0fd547054791aeae4edc5c986dbf6fd55f1"),
    "unwrapped_cap": ("3822009569e6f07d65fe9e5344380a82ff80ad9747b1f89bce78f487b9c794ff", "30ac7f3138933261d90d84375d4283391031ffde5fe8f49f0e3b9e3398d356f7", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "6d396d4734e19fbccdc3053210c9f22a09248a912720bd4edeb7f48f53b756c3"),
    "offered_unwrapped": ("9aaebbf5910e302e259fc10eedd6219e5378224ed1a5af4d2fd77e8c601cab7f", "9adad698e34c9aec431b5820f6c9a5f6e5e12e16f80ac103c94bc8639818f2d3", "80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28", "bbc43b9d62bb261db7e0bf9a80dbe0fd547054791aeae4edc5c986dbf6fd55f1"),
}


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources(m51):
    files = (HERE / "run.py", HERE / "observe.py", HERE / "probe.rs",
             HERE / "test_observe.py", M51 / "service.rs", M51 / "system.xml")
    result = m51["sources"]()
    result.update({str(p.relative_to(ROOT)): sha(p) for p in files})
    return result


def rust(m2, board, source, dest, env=None, cfg=None):
    lib = board / "lib"
    command = ["rustc", "--edition", "2024", "--target", m2["TARGET"],
               "-D", "warnings", "-C", "panic=abort", "-C", "opt-level=s",
               "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
               "-l", "static=microkit"]
    if cfg:
        command.extend(("--cfg", cfg))
    command.extend((str(source), "-o", str(dest)))
    result = subprocess.run(command, cwd=dest.parent, env={**m2["ENV"], **(env or {})},
                            check=True, capture_output=True, text=True, timeout=60)
    require(not result.stdout and not result.stderr, "unexpected Rust build output")


def build_case(case, m51, m50, m2, sdk, board, clean, work, evidence, graph):
    case_work = work / case
    case_work.mkdir()
    rust(m2, board, HERE / "probe.rs", case_work / "A.elf", {"M5_CASE": case})
    shutil.copyfile(clean / "B.elf", case_work / "B.elf")
    cfg = SERVICE_CFG.get(case)
    if cfg:
        rust(m2, board, M51 / "service.rs", case_work / "service.elf", cfg=cfg)
    else:
        shutil.copyfile(clean / "service.elf", case_work / "service.elf")
    built, spec = m51["build_image"](m2, sdk, case_work, "image",
                                      (M51 / "system.xml").read_text())
    require(inspect(spec, m51["PRIORITIES"]) == graph,
            f"{case}: generated graph changed")
    payload = m51["m50_kernel_payload"]((board / "elf/sel4.elf").read_bytes(),
                                         (built / "loader.img").read_bytes())
    require(payload["sha256"] ==
            "0729c269a0619be34bb1a1ed8034c1b14ccdad82705c2e7666e4cb4e2d098bb0",
            f"{case}: wrong kernel load bytes")
    m51["save_image"](built, evidence / case, board)
    hashes = {name: sha(evidence / case / name)
              for name in ("loader.img", "capdl.json", "A.elf", "B.elf",
                           "service.elf", "initialiser.elf", "monitor.elf")}
    require((hashes["loader.img"], hashes["A.elf"], hashes["service.elf"],
             hashes["capdl.json"]) == PINS[case]
            and hashes["B.elf"] == m51["PINS"]["B.elf"]
            and hashes["initialiser.elf"] == m50["PINS"]["initialiser"]
            and hashes["monitor.elf"] == m50["PINS"]["monitor"],
            f"{case}: unreviewed ELF or image bytes")
    return dict(hashes=hashes, kernel_payload=payload)


def build(m40_path):
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "M5.2 variants cover the pinned Apple Silicon host only")
    m51 = runpy.run_path(str(M51 / "run.py"))
    m50 = runpy.run_path(str(M50 / "run.py"))
    m51["m50_kernel_payload"] = m50["kernel_payload"]
    m2 = runpy.run_path(str(M2 / "run.py"))
    before = sources(m51)
    base = m51["build"](m40_path)
    record = json.loads((base / "record.json").read_text())
    evidence_root = ROOT / ".evidence/m52-adversarial"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    with tempfile.TemporaryDirectory(dir=evidence) as temp:
        work = Path(temp)
        archive = m2["ARCHIVE"]
        require(archive.is_file() and sha(archive) == m2["HOSTS"][("Darwin", "arm64")][2],
                "changed Microkit SDK archive")
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(work),
                        "microkit-sdk-2.4.0/bin/microkit",
                        "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
                        "microkit-sdk-2.4.0/VERSION"], check=True, timeout=60)
        sdk = work / "microkit-sdk-2.4.0"
        board = sdk / "board/qemu_virt_aarch64/release"
        require(sha(sdk / "bin/microkit") == m50["PINS"]["microkit"],
                "changed Microkit builder")
        require(sha(board / "include/sel4/shared_types.h") ==
                "e0b4182a43251bb29d8d6745bb2f730f748da469cf5189a46da3692611ce624f",
                "changed IPC buffer layout header")
        m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            shutil.copyfile(Path(m40_path).resolve() / "restricted" / name,
                            board / target)
            require(sha(board / target) == m40["DISABLED"][name],
                    f"wrong variant kernel input {name}")
        clean = base / "clean"
        outputs = {case: build_case(case, m51, m50, m2, sdk, board, clean, work,
                                    evidence, record["generated"])
                   for case in CASES}
        require(sources(m51) == before, "M5.2 source changed during build")
        result = dict(sources=before, base_record_sha256=sha(base / "record.json"),
                      base_loader=record["artifacts"]["clean"]["loader.img"],
                      m40=record["m40"], sdk_archive=sha(archive),
                      builder=sha(sdk / "bin/microkit"),
                      kernel=sha(board / "elf/sel4.elf"),
                      generated=record["generated"], cases=outputs,
                      status="BUILT; LIVE ADVERSARIAL RESULT OPEN")
        (evidence / "record.json").write_text(json.dumps(result, indent=2) + "\n")
    print("M5.2 evidence", evidence.relative_to(ROOT))
    for case, output in outputs.items():
        print(case, output["hashes"]["loader.img"],
              output["hashes"]["A.elf"], output["hashes"]["service.elf"])
    return evidence


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m5.2", description=__doc__)
    parser.add_argument("action", choices=("check", "build", "all"))
    parser.add_argument("--m40", help="fresh M4.0 evidence directory")
    args = parser.parse_args()
    if args.action != "check" and args.m40 is None:
        parser.error("--m40 is required for build and all")
    if args.action in ("check", "all"):
        subprocess.run([sys.executable, "-B", str(HERE / "test_observe.py"), "-v"],
                       check=True, timeout=60)
        if args.action == "check":
            return
    directory = build(args.m40)
    if args.action == "all":
        runpy.run_path(str(HERE / "observe.py"))["observe"](directory)
    else:
        print("M5.2 build only; no denial evidence")


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        sys.exit(f"FAIL M5.2: {exc}")
