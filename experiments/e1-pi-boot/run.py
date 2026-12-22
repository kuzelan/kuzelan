"""Compare the stock Pi memory fault with an experimental 8 GiB QEMU boot."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "experiments/e1-pi-boot"
CLASSIC = ROOT / "experiments/m2.6-classic-boot"
CACHE = ROOT / ".tools/m26"
TOOLS = ROOT / "tools/verification"
sys.path[:0] = [str(SRC), str(TOOLS)]
from pi_boot import BOARD, C_2G, CONTROL, REFERENCE, digest, trial
from qemu_remote import require
import qemu8
import root_memory


def fingerprint():
    files = [ROOT / "kuzelan", SRC / "run.py", CLASSIC / "run.py",
             ROOT / "experiments/m2-microkit-boot/run.py",
             ROOT / "experiments/m2.7-kernel-proofs/run.py"]
    files.extend([CLASSIC / "build.sh", CLASSIC / "Dockerfile", CLASSIC / "sources.json",
                  TOOLS / "qemu_remote.py",
                  SRC / "pi_boot.py", SRC / "qemu8.py", SRC / "test_pi_boot.py", SRC / "boot.rs",
                  SRC / "root_memory.py", SRC / "allocate.rs"])
    return {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in files}


def fresh():
    result = subprocess.run([ROOT / "kuzelan", "m2.6", "all"], cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            timeout=900)
    print(result.stdout, end="")
    result.check_returncode()
    directory, = re.findall(r"^Evidence (.+)$", result.stdout, re.M)
    return Path(directory)


def control_build(out, kernel, builder):
    """Only the disposable control substitutes the upstream 2 GiB memory overlay."""
    endpoint = os.environ.get("DOCKER_HOST")
    if os.environ.get("DOCKER_CONTEXT") or not endpoint:
        endpoint = subprocess.check_output(["docker", "context", "inspect", "--format",
                                            "{{.Endpoints.docker.Host}}"], text=True, timeout=15).strip()
    require(endpoint.startswith("unix://"), "select a local Docker daemon")
    require(builder["recipe"] == digest((CLASSIC / "Dockerfile").read_bytes())
            and re.fullmatch("sha256:[a-f0-9]{64}", builder["image"]), "unexpected builder")
    recipe = (CLASSIC / "build.sh").read_text()
    profile = "-C src/kernel/configs/AARCH64_bcm2711_verified.cmake"
    require(recipe.count(profile) == 1, "changed M2.6 profile selection")
    out.mkdir()
    (out / "build.sh").write_text(recipe.replace(profile, profile + " -DRPI4_MEMORY=2048"))
    (out / "inputs").write_text("seL4 kernel\n")
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        archive = Path(temp) / "seL4.tar.gz"
        shutil.copyfile(CACHE / archive.name, archive)
        require(digest(archive.read_bytes()) == kernel["sha256"], "changed seL4 archive")
        command = ["docker", "run", "--rm", "--pull=never", "--network=none", "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
                   "-v", f"{temp}:/inputs:ro", "-v", f"{out}:/out", "-w", "/tmp", builder["image"],
                   "bash", "/out/build.sh", "pi"]
        with (out / "build.log").open("w") as log:
            subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=300)
    return command


def verify(folder, c_hash, header, elf_hash):
    data = {name: (folder / name).read_bytes()
            for name in ("kernel_all_pp.c", "gen_config.h", "kernel.elf")}
    pins = dict(zip(data, (c_hash, header, elf_hash)))
    for name, raw in data.items():
        require(digest(raw) == pins[name], f"unreviewed {folder.name}/{name}")
    return pins, data["kernel.elf"]


def boot8(out, shim, elf, stock):
    """Change only the machine. Keep the stock class in this binary as a control."""
    exe, record = qemu8.selected()
    version = subprocess.check_output([exe, "--version"], text=True, timeout=10).splitlines()[0]
    require(version == "QEMU emulator version 11.1.3 (kuzelan-e1-8g)", "wrong E1 emulator")
    monitor = [str(exe), "-machine", qemu8.MACHINE, *BOARD[3:], "-m", "8G"]
    monitor[monitor.index("-monitor") + 1] = "stdio"
    tree = subprocess.run(monitor, input="info mtree\nquit\n", text=True, capture_output=True,
                          check=True, timeout=15).stdout
    (out / "mtree.txt").write_text(tree)
    mapping = {line.strip() for line in tree.splitlines()}
    for line in ("0000000000000000-00000000fbffffff (prio 0, ram): alias e1-low @ram "
                 "0000000000000000-00000000fbffffff",
                 "00000000fc000000-00000000fdffffff (prio 1, i/o): bcm2838-peripherals",
                 "00000000ff841000-00000000ff841fff (prio 0, i/o): gic_dist",
                 "0000000100000000-00000001ffffffff (prio 0, ram): alias e1-high @ram "
                 "0000000100000000-00000001ffffffff"):
        require(line in mapping,
                "unexpected QEMU CPU memory map")
    same = trial(out / "local-stock", shim, elf, False, executable=exe)
    require(same["stops"] == stock["stops"] and same["images"] == stock["images"],
            "stock Pi changed in local QEMU")
    high = trial(out / "high", shim, elf, False, executable=exe, eight=True)
    repeat = trial(out / "repeat", shim, elf, False, executable=exe, eight=True)
    require(high == repeat and high["images"] == stock["images"]
            and high["kernel_elf"] == stock["kernel_elf"] == REFERENCE,
            "reference or 8 GiB observations changed")
    require(all(high["stops"][k] == stock["stops"][k] for k in ("entry", "init", "freemem", "store")),
            "kernel state diverged before high memory store")
    require(qemu8.selected() == (exe, record), "local QEMU changed")
    return dict(local_build=record, version=version, monitor=monitor, tree_sha256=digest(tree.encode()),
                local_stock=same, high=high, repeat=repeat)


def assemble(m2, src, dest, entry, *flags):
    m2["run"]("rustfmt", "--edition", "2024", "--check", SRC / src)
    m2["run"]("rustc", "--edition", "2024", "--target", m2["TARGET"], "-Cpanic=abort",
              "-C", f"link-arg=--image-base={entry:#x}", "-C", f"link-arg=-Ttext={entry:#x}",
              "-C", "link-arg=--oformat=binary", "-C", "link-arg=--entry=start",
              SRC / src, *flags, "-o", dest)
    return dest.read_bytes()


def execute(build, *, eight=False, memory=False):
    if eight:
        qemu8.selected()
    sources = fingerprint()
    m2 = runpy.run_path(str(ROOT / "experiments/m2-microkit-boot/run.py"))
    pins = runpy.run_path(str(ROOT / "experiments/m2.7-kernel-proofs/run.py"))
    kernel = json.loads((CLASSIC / "sources.json").read_text())["seL4"]
    builder = json.loads((CACHE / "builder.json").read_text())
    qemu = m2["run"](BOARD[0], "--version").splitlines()[0]
    require(qemu.split()[:4] == ["QEMU", "emulator", "version", "11.1.3"], "E1 needs QEMU 11.1.3")
    binary = Path(shutil.which(BOARD[0]))
    qemu_sha = digest(binary.read_bytes())
    rust = m2["run"]("rustc", "-vV")
    require(rust.startswith("rustc 1.100.1 "), "E1 needs M2 Rust")
    build = build.resolve() if build else fresh()
    manifest = json.loads((build / "manifest.json").read_text())
    require(manifest["upstream"]["seL4"] == kernel and kernel["revision"] == pins["KERNEL"]
            and manifest["builder"] == builder, "unmatched M2.6 kernel or builder")
    reference = (build / "pi", pins["C_INPUT"], pins["HEADER"], REFERENCE)
    measured, elf = verify(*reference)
    record = json.loads((build / "pi/record.json").read_text())
    require(all(record["sha256"][key] == value for key, value in measured.items()), "M2.6 record drift")

    parent = ROOT / ".evidence/e1"
    parent.mkdir(parents=True, exist_ok=True)
    prefix = "memory-" if memory else "boot-8g-" if eight else "all-"
    out = Path(tempfile.mkdtemp(dir=parent, prefix=prefix))
    print("Evidence", out, flush=True)
    probe = BOARD + ["-m", "8G"]
    result = subprocess.run(probe, capture_output=True, text=True, timeout=10)
    require(result.returncode == 1 and result.stderr.strip() ==
            "qemu-system-aarch64: Invalid RAM size, should be 2 GiB", "unexpected 8 GiB response")
    shim = assemble(m2, "boot.rs", out / "shim.bin", 0x80000)
    first = trial(out / "reference", shim, elf, False)
    print("Reference failed at EL2 clearing CNode memory at PA 0x1fffc0000", flush=True)

    if eight:
        extra = boot8(out, shim, elf, first)
        if memory:
            exe, record = qemu8.selected()
            require(record == extra["local_build"], "local QEMU changed")
            loader = assemble(m2, "boot.rs", out / "memory.bin", 0x80000, "--cfg", "memory")
            program = assemble(m2, "allocate.rs", out / "allocate.bin", 0x400000)
            extra["memory"] = root_memory.measure(out, exe, elf, extra["high"], loader, program)
            again = trial(out / "original", shim, elf, False, executable=exe, eight=True)
            require(again == extra["high"] and qemu8.selected() == (exe, record),
                    "original 8 GiB observations not restored")
            extra["memory"]["restored"] = again
    else:
        command = control_build(out / "comparison-build", kernel, builder)
        compared, other = verify(out / "comparison-build", C_2G, pins["HEADER"], CONTROL)
        require(compared["kernel_all_pp.c"] != measured["kernel_all_pp.c"], "control did not change C")
        comparison = trial(out / "comparison", shim, other, True)
        extra = dict(comparison_inputs=compared, comparison_build=command, comparison=comparison)
        print("Separate 2 GiB control reached EL0 and set x15 to 0x77. No matching replay.")
    require(verify(*reference) == (measured, elf), "reference drift")
    restored = trial(out / "restored", shim, elf, False)
    require(first == restored, "inconsistent reference observations")
    require(fingerprint() == sources and digest(binary.read_bytes()) == qemu_sha, "inputs changed")
    evidence = dict(sources=sources, kernel=kernel, builder=builder, build=str(build),
                    qemu=qemu, qemu_sha256=qemu_sha, rust=rust, reference_inputs=measured,
                    probe=probe,
                    probe_exit=result.returncode, probe_stderr=result.stderr, reference=first,
                    restored=restored, reference_boot="EL0" if eight else "BLOCKED", **extra)
    (out / "result.json").write_text(json.dumps(evidence, indent=2) + "\n")
    if eight:
        print("PASS E1 · identical reference ELF · stock abort → 8 GiB EL0 twice → stock abort")
        mem = extra["high"]["stops"]["done"]["high"]["untyped"]
        print(f"Baseline root normal untyped: {mem['normal_bytes']:,} bytes in {mem['normal_caps']} caps, "
              f"plus {mem['device_caps']} device caps")
        print("BootInfo at PA 0x1fffe3000, PC 0x400004, x15 = 0x77. Boot and binary remain unproved.")
        if memory:
            print("Root image pages | Normal MiB | Empty slots at entry | Physical page written")
            for row in extra["memory"]["layouts"]:
                layout = row["probe"]["stops"]["layout"]
                print(f"{row['pages']:16} | {row['normal_bytes']/2**20:10.2f} | "
                      f"{layout['empty_slots']:20} | {layout['allocation']['pa']:#x}")
            print("PASS E1 memory · retype → occupied slot denied → map and write · baseline restored")
    else:
        print("E1 reproduced · REFERENCE BOOT BLOCKED · abort → unmatched EL0 control → abort")


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan e1", description=__doc__)
    parser.add_argument("action", choices=("check", "all", "setup-8g", "boot-8g", "memory"))
    parser.add_argument("--build", type=Path, help="reuse the printed M2.6 evidence directory")
    args = parser.parse_args()
    if args.build and args.action not in ("all", "boot-8g", "memory"):
        parser.error("--build requires all, boot-8g or memory")
    subprocess.run([sys.executable, "-B", SRC / "test_pi_boot.py"], check=True, timeout=30)
    if args.action == "setup-8g":
        qemu8.prepare()
    elif args.action in ("all", "boot-8g", "memory"):
        execute(args.build, eight=args.action != "all", memory=args.action == "memory")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL E1: {error}")
