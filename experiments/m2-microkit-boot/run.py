"""Build and observe one Rust Microkit protection domain. Only setup downloads."""

import argparse
import hashlib
import json
import logging
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
BOOT = Path("experiments/m2-microkit-boot")
sys.path.insert(0, str(ROOT / BOOT))
from serial_observer import BootError, CONTROL, READY

TOOLS = ROOT / ".tools"
ARCHIVE = TOOLS / "m2/sdk.tar.gz"
RUST = "1.100.1"
TARGET = "aarch64-unknown-none-softfloat"
VERSION = "2.4.0"
SDK = f"microkit-sdk-{VERSION}"
BOARD = "qemu_virt_aarch64"
CONFIG = "debug"
KERNEL = "d5ae059a020d878641904a42e7764954710856945554ecf85ab342c7ba449750"
HOSTS = {
    ("Darwin", "arm64"): ("macos-aarch64", "11.1.3",
        "37b710257ac1f6e2a511d8acb7adb4d0953e3b8ac2f4c5ab3b021f81b1ecc094"),
    ("Linux", "x86_64"): ("linux-x86-64", "8.2.2",
        "10bc305713965a01e52b6c7567cea4952b0cc4dde4befa2e6e72b8dce2715f6b"),
}
ENV = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ}
ENV.update(RUSTUP_HOME=str(TOOLS / "rustup"), CARGO_HOME=str(TOOLS / "cargo"),
           RUSTUP_TOOLCHAIN=RUST)
QEMU = ["qemu-system-aarch64", "-machine", "virt-8.2,virtualization=on,gic-version=2",
        "-cpu", "cortex-a53", "-accel", "tcg", "-smp", "1", "-m", "2G",
        "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio",
        "-nic", "none", "-no-reboot", "-device",
        "loader,file=loader.img,addr=0x70000000,cpu-num=0"]


def require(ok, message):
    if not ok:
        raise BootError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command, cwd=ROOT, timeout=60):
    logging.info("+ %s", shlex.join(map(str, command)))
    result = subprocess.run(command, cwd=cwd, env=ENV, timeout=timeout, check=True,
                            stdout=subprocess.PIPE, text=True)
    if result.stdout:
        logging.info("%s", result.stdout.rstrip())
    logging.info("[exit 0]")
    return result.stdout.strip()


def setup(host, checksum):
    ARCHIVE.parent.mkdir(parents=True, exist_ok=True)
    if not ARCHIVE.exists() or sha(ARCHIVE) != checksum:
        url = f"https://github.com/seL4/microkit/releases/download/{VERSION}/{SDK}-{host}.tar.gz"
        run("curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
            "--retry", "2", url, "-o", ARCHIVE, timeout=300)
    require(sha(ARCHIVE) == checksum, "Microkit SDK checksum mismatch")
    run("rustup", "toolchain", "install", RUST, "--profile", "minimal",
        "--component", "rustfmt", "--target", TARGET, "--no-self-update", timeout=300)


def build(sdk, out, variant):
    lib = sdk / "board" / BOARD / CONFIG / "lib"
    source = (ROOT / BOOT / "task.rs").read_bytes()
    require(source.count(READY) == 1 and CONTROL not in source, "unexpected task marker")
    if variant == "control":
        source = source.replace(READY, CONTROL)
    (out / "task.rs").write_bytes(source)
    live = variant == "live"
    shutil.copyfile(ROOT / BOOT / ("live.xml" if live else "system.xml"), out / "system.xml")
    flags = ["--cfg", "live"] if live else []
    run("rustc", "--edition", "2024", "--target", TARGET, "-D", "warnings",
        *flags,
        "-C", "panic=abort", "-C", "opt-level=s", "-C", f"link-arg=-T{lib}/microkit.ld",
        "-L", f"native={lib}", "-l", "static=microkit", "task.rs", "-o", "task.elf", cwd=out)
    run(sdk / "bin/microkit", "system.xml", "--board", BOARD, "--config", CONFIG,
        "-o", "loader.img", "-r", "report.txt", cwd=out)


def live_console(sdk):
    """Stream QEMU directly to the terminal. Only an operator stop is normal."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        build(sdk, out, "live")
        print("\nLive serial console · Ctrl+C to stop\n", flush=True)
        stopping = False

        def request_stop(signum, frame):
            nonlocal stopping
            stopping = True

        # Keep terminal interrupts in the launcher so it can reap the emulator.
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, request_stop)
        with subprocess.Popen(QEMU, cwd=out, env=ENV, stdin=subprocess.DEVNULL,
                              start_new_session=True) as emulator:
            while not stopping:
                try:
                    status = emulator.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    continue
                raise BootError(f"unexpected QEMU exit {status}")
            emulator.terminate()
            try:
                status = emulator.wait(timeout=2)
            except subprocess.TimeoutExpired:
                emulator.kill()
                emulator.wait()
                raise BootError("QEMU required a forced stop")
            require(status in (0, -signal.SIGTERM), f"unexpected QEMU shutdown {status}")
        print("\nKuzelan stopped.")


def boot(sdk, evidence, label):
    folder = evidence / label
    folder.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        build(sdk, out, label)
        hashes = {name: sha(out / name) for name in ("task.rs", "system.xml", "task.elf", "loader.img")}
        print(label, hashes, flush=True)
        command = [sys.executable, "-B", str(ROOT / BOOT / "serial_observer.py"), *QEMU]
        print("+", shlex.join(command), flush=True)
        try:
            checker = subprocess.run(command, cwd=out, env=ENV, stdout=subprocess.PIPE,
                                     text=True, timeout=12)
        finally:
            for name in ("serial.log", "qemu.stderr", "report.txt"):
                if (out / name).exists():
                    shutil.copyfile(out / name, folder / name)
        require(checker.returncode in (0, 2), f"{label}: boot checker failed ({checker.returncode})")
        observation = json.loads(checker.stdout)
        observation["checker_exit"] = checker.returncode
        require(sha(out / "loader.img") == hashes["loader.img"], "image changed during boot")
    observation.update(sha256=hashes, qemu=QEMU)
    (folder / "result.json").write_text(json.dumps(observation, indent=2) + "\n")
    print((folder / "serial.log").read_text(errors="replace"), end="")
    result = observation["result"]
    print(f"{label}: {result} (checker exit {checker.returncode}), marker {observation['marker_ms']} ms, "
          f"QEMU stopped by harness (exit {observation['qemu_exit']})", flush=True)
    expected = ("missing-ready", 2) if label == "control" else ("ready", 0)
    require((result, checker.returncode) == expected, f"{label}: expected {expected}, got {result}")
    return hashes


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m2", description=__doc__)
    parser.add_argument("action", choices=["setup", "run", "demo", "negative-control", "all"],
                        help="run streams the live serial console until Ctrl+C. demo checks one boot.")
    action = parser.parse_args().action
    execute(action)
    if action != "run":
        print("PASS", action)


def execute(action):
    if action == "run":
        print("Building Kuzelan for QEMU (AArch64)…", flush=True)
    else:
        logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    host = (platform.system(), platform.machine())
    require(host in HOSTS, f"unsupported host {host}")
    suffix, version, checksum = HOSTS[host]
    qemu = run(QEMU[0], "--version").splitlines()[0]
    require(qemu.split()[:4] == ["QEMU", "emulator", "version", version], f"expected QEMU {version}")
    if action == "setup":
        setup(suffix, checksum)
        return
    require(ARCHIVE.is_file() and sha(ARCHIVE) == checksum, "missing or invalid SDK, run ./kuzelan m2 setup")
    rustc = run("rustc", "--version", "--verbose")
    require(rustc.startswith(f"rustc {RUST} "), "unexpected Rust version")
    run("rustfmt", "--version")
    run("rustfmt", "--edition", "2024", "--check", BOOT / "task.rs")
    if action == "all":
        run(sys.executable, "-B", BOOT / "test_observe.py")

    with tempfile.TemporaryDirectory() as temp:
        # Use a fresh subset of the checked SDK. Never use a mutable unpacked cache.
        run("tar", "-xzf", ARCHIVE, "-C", temp, f"{SDK}/bin/microkit",
            f"{SDK}/board/{BOARD}/{CONFIG}", f"{SDK}/VERSION")
        sdk = Path(temp) / SDK
        board = sdk / "board" / BOARD / CONFIG
        files = ["elf/sel4.elf", "elf/loader.elf", "elf/initialiser.elf", "elf/monitor.elf",
                 "lib/libmicrokit.a", "lib/microkit.ld", "include/kernel/gen_config.h"]
        artifacts = {name: sha(board / name) for name in files}
        require(artifacts["elf/sel4.elf"] == KERNEL, "unexpected seL4 kernel")
        if action == "run":
            live_console(sdk)
            return
        parent = ROOT / ".evidence/m2"
        parent.mkdir(parents=True, exist_ok=True)
        evidence = Path(tempfile.mkdtemp(prefix=action + "-", dir=parent))
        print("Evidence:", evidence.relative_to(ROOT), flush=True)
        inputs = ["kuzelan", str(BOOT / "run.py")] + [str(BOOT / name) for name in (
            "task.rs", "system.xml", "serial_observer.py", "test_observe.py", "live.xml", "test_live.py")]
        sources = {p: sha(ROOT / p) for p in inputs}
        if action == "all":
            run(sys.executable, "-B", BOOT / "test_live.py", "-v")
        manifest = dict(host=host, python=platform.python_version(), rustc=rustc, qemu=qemu,
                        sdk=VERSION, sdk_sha256=checksum, board=BOARD, config=CONFIG,
                        sel4_commit="62e345c240a15671484530b4e6e069ce266c28d7",
                        qemu_sha256=sha(Path(shutil.which(QEMU[0]))),
                        sdk_files=artifacts, sources=sources)
        (evidence / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        print(f"Microkit {VERSION} {BOARD}/{CONFIG} seL4 SHA-256 {KERNEL}")
        if action == "demo":
            boot(sdk, evidence, "positive")
        else:
            first = boot(sdk, evidence, "positive")
            mutant = boot(sdk, evidence, "control")
            final = boot(sdk, evidence, "restored")
            for name in ("task.elf", "loader.img"):
                require(first[name] != mutant[name], f"control did not change {name}")
            require(first == final, "clean rebuild differed from the original")
        require(all(sha(ROOT / p) == h for p, h in sources.items()), "boot sources changed")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (BootError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL: {exc}")
