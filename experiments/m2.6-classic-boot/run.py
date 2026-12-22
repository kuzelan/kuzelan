"""Build classic seL4 and a separate Pi kernel reference. Only setup downloads."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "experiments/m2.6-classic-boot"
sys.path.insert(0, str(SRC))
from observe import BootError, CONTROL, READY
from checks import check_pi_inputs, check_pi_rejections, check_rejections, packaging, profile, require

CACHE = ROOT / ".tools/m26"
LOCK = json.loads((SRC / "sources.json").read_text())
DOCKERFILE = SRC / "Dockerfile"
RUST = "1.100.1"
ENV = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ}
ENV.update(RUSTUP_HOME=str(ROOT / ".tools/rustup"), CARGO_HOME=str(ROOT / ".tools/cargo"),
           RUSTUP_TOOLCHAIN=RUST)
MACHINE = "virt-8.2,virtualization=on,gic-version=2,dtb-randomness=off"
ARGS = ["-cpu", "cortex-a53", "-accel", "tcg", "-smp", "1", "-m", "2G",
        "-nodefaults", "-display", "none", "-monitor", "none", "-nic", "none"]
QEMU = ["qemu-system-aarch64", "-machine", MACHINE, *ARGS, "-serial", "stdio",
        "-no-reboot", "-device", "loader,file=image.elf,cpu-num=0"]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def run(*args, **opts):
    return subprocess.run(args, check=True, timeout=300, **opts)


def setup():
    CACHE.mkdir(parents=True, exist_ok=True)
    for name, info in LOCK.items():
        dest = CACHE / f"{name}.tar.gz"
        if not dest.is_file() or sha(dest) != info["sha256"]:
            url = f"https://codeload.github.com/seL4/{name}/tar.gz/{info['revision']}"
            with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
                archive = Path(tmp) / dest.name
                run("curl", "-fsSL", "--proto", "=https", "--retry", "2", url, "-o", archive)
                require(sha(archive) == info["sha256"], f"checksum mismatch for {name}")
                archive.replace(dest)
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        iid = Path(tmp) / "id"
        run("docker", "build", "--iidfile", iid, "-t", "kuzelan-m26:local", "-",
            input=DOCKERFILE.read_bytes())
        save(CACHE / "builder.json", dict(image=iid.read_text().strip(), recipe=sha(DOCKERFILE)))


def child(out, control):
    source = (SRC / "task.rs").read_bytes()
    require(source.count(READY) == 1 and CONTROL not in source, "unexpected task source")
    (out / "task.rs").write_bytes(source.replace(READY, CONTROL) if control else source)
    run("rustc", "--edition=2024", "--target", "aarch64-unknown-none-softfloat", "-Dwarnings",
        "-C", "panic=abort", "-C", "opt-level=s", "-C", f"link-arg=-T{SRC}/task.ld",
        "task.rs", "-o", "task.elf", cwd=out, env=ENV)
    run(QEMU[0], "-machine", MACHINE + ",dumpdtb=virt.dtb", *ARGS, "-serial", "none",
        cwd=out, env=ENV)


def build(evidence, inputs, image, variant):
    out = evidence / variant
    out.mkdir()
    pi, control = variant == "pi", variant == "control"
    start = time.monotonic()
    if not pi:
        child(out, control)
    (out / "inputs").write_text("".join(f"{k} {v['path']}\n" for k, v in LOCK.items()
                                        if not pi or k == "seL4"))
    command = ["docker", "run", "--pull=never", "--rm", "--network=none", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{inputs}:/inputs:ro", "-v", f"{SRC}:/classic:ro", "-v", f"{out}:/out",
               "-w", "/tmp", image, "bash", "/classic/build.sh", "pi" if pi else "virt"]
    with (out / "build.log").open("w") as log:
        run(*command, stdout=log, stderr=subprocess.STDOUT)
    seconds = round(time.monotonic() - start, 3)
    config = profile(out, pi)
    if not pi:
        packaging(out, control)
    hashes = {p.name: sha(p) for p in sorted(out.iterdir()) if p.name != "build.log"}
    target = "kernel.elf" if pi else "image.elf"
    size = (out / target).stat().st_size
    print(f"{variant} {seconds}s {size} bytes {target} SHA-256 {hashes[target]}", flush=True)
    record = dict(seconds=seconds, bytes=size, config=config, sha256=hashes)
    if not pi:
        result = subprocess.run([sys.executable, "-B", SRC / "observe.py", out, *QEMU],
                                cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=10)
        expected = 2 if control else 0
        require(result.returncode == expected, f"observer exited {result.returncode} {result.stderr}")
        observation = json.loads(result.stdout)
        require(observation["result"] == ("missing-ready" if control else "ready"), "wrong verdict")
        require(sha(out / target) == hashes[target], "image changed during observation")
        record.update(boot=observation, observer_exit=result.returncode,
                      serial=sha(out / "serial.log"), stderr=sha(out / "qemu.stderr"))
        print(f"  {observation['result']} (checker exit {result.returncode})", flush=True)
    save(out / "record.json", record)
    return hashes


def baseline(evidence):
    """Time the existing quiet M2 build from its local SDK without modifying M2."""
    m2 = runpy.run_path(str(ROOT / "experiments/m2-microkit-boot/run.py"))
    archive = m2["ARCHIVE"]
    expected = m2["HOSTS"][platform.system(), platform.machine()][2]
    require(sha(archive) == expected, "run ./kuzelan m2 setup")
    sdk = m2["SDK"]
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        start = time.monotonic()
        run("tar", "-xzf", archive, "-C", out, f"{sdk}/bin/microkit",
            f"{sdk}/board/{m2['BOARD']}/{m2['CONFIG']}", f"{sdk}/VERSION")
        m2["build"](out / sdk, out, "positive")
        seconds = round(time.monotonic() - start, 3)
        image = out / "loader.img"
        size = image.stat().st_size
        digest = sha(image)
        save(evidence / "microkit.json", dict(seconds=seconds, bytes=size, sha256=digest, sdk=expected))
        print(f"Microkit {seconds}s {size} bytes loader.img SHA-256 {digest}", flush=True)


def sources():
    files = [*SRC.glob("*"), ROOT / "kuzelan", *ROOT.glob("experiments/m2-microkit-boot/*"),
             ROOT / "experiments/m2.7-kernel-proofs/run.py", ROOT / "experiments/m2.7-kernel-proofs/replay/gate.py"]
    return {str(p.relative_to(ROOT)): sha(p) for p in sorted(files) if p.is_file()}


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m2.6", description=__doc__)
    parser.add_argument("action", choices=["setup", "demo", "all"])
    action = parser.parse_args().action
    # This experiment grants the daemon access to a private build directory.
    endpoint = os.environ.get("DOCKER_HOST")
    if os.environ.get("DOCKER_CONTEXT") or not endpoint:
        endpoint = run("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}",
                       stdout=subprocess.PIPE, text=True).stdout.strip()
    require(endpoint.startswith("unix://"), "select a local Docker daemon")
    if action == "setup":
        setup()
        return
    builder = json.loads((CACHE / "builder.json").read_text())
    require(builder["recipe"] == sha(DOCKERFILE) and re.fullmatch("sha256:[a-f0-9]{64}", builder["image"]),
            "run ./kuzelan m2.6 setup")
    version = {("Darwin", "arm64"): "11.1.3", ("Linux", "x86_64"): "8.2.2"}
    qemu = run(QEMU[0], "--version", env=ENV, stdout=subprocess.PIPE).stdout.decode().splitlines()[0]
    require(qemu.split()[:4] == ["QEMU", "emulator", "version",
            version.get((platform.system(), platform.machine()))], "unsupported QEMU or host")
    rust = run("rustc", "-vV", env=ENV, stdout=subprocess.PIPE).stdout.decode()
    require(rust.startswith(f"rustc {RUST} "), "unexpected rustc")
    run("rustfmt", "--edition=2024", "--check", SRC / "task.rs", env=ENV)
    if action == "all":
        run(sys.executable, "-B", SRC / "test_observe.py", cwd=ROOT)
    parent = ROOT / ".evidence/m26"
    parent.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(prefix=action + "-", dir=parent))
    print(f"Evidence {evidence}", flush=True)
    before = sources()
    save(evidence / "manifest.json", dict(sources=before, upstream=LOCK, rust=rust, builder=builder,
        qemu=qemu, qemu_sha256=sha(Path(shutil.which(QEMU[0]))), command=QEMU))
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        for name, info in LOCK.items():
            archive = Path(tmp) / f"{name}.tar.gz"
            shutil.copyfile(CACHE / archive.name, archive)
            require(sha(archive) == info["sha256"], f"checksum mismatch for {name}")
        def make(variant):
            return build(evidence, tmp, builder["image"], variant)
        first = make("positive")
        if action == "all":
            control = make("control")
            restored = make("restored")
            for name in ("task.elf", "task.bin", "root.elf", "image.elf"):
                require(first[name] != control[name], f"control failed to change {name}")
            require(first["kernel.elf"] == control["kernel.elf"], "control changed kernel")
            require(first == restored, f"clean rebuild differences: {[k for k in first if first[k] != restored[k]]}")
            pi = make("pi")
            replay = runpy.run_path(str(ROOT / "experiments/m2.7-kernel-proofs/run.py"))
            expected = {"kernel_all_pp.c": replay["C_INPUT"], "gen_config.h": replay["HEADER"]}
            check_pi_inputs(pi, expected)
            print("Pi C and configuration header match M2.7")
            check_pi_rejections(evidence / "pi", pi, expected)
            baseline(evidence)
            check_rejections(evidence / "positive", evidence / "pi", Path(tmp))
        else:
            print((evidence / "positive/serial.log").read_text())
    require(sources() == before, "sources changed")
    print("PASS · classic boot experiment")


if __name__ == "__main__":
    try:
        main()
    except (BootError, OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL: {error}")
