"""Local M1 gates. Only setup needs network access."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
M1 = Path("experiments/m1-verified-read")
TOOLS = ROOT / ".tools"
RUST = "1.100.1"
VERUS = "0.2026.12.13.c2ee748"
HOSTS = {
    ("Darwin", "arm64"): ("arm64-macos", "cd4dadc450ecead8bc9b52a7e14f8da43d9d38d4fc57f157a23fc06a08afa6e3"),
    ("Linux", "x86_64"): ("x86-linux", "89abcab3d7c28414c3f6b8a438e67a5d1f45d4432e67a6f565130be60d76e865"),
}
HOST, SHA = HOSTS[platform.system(), platform.machine()]
BIN = TOOLS / f"verus-{HOST}"
ARCHIVE = TOOLS / "verus.zip"
# Keep ambient build flags, wrappers, verifier options and solver paths out.
ENV = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ}
ENV.update(RUSTUP_HOME=str(TOOLS / "rustup"), CARGO_HOME=str(TOOLS / "cargo"),
           RUSTUP_TOOLCHAIN=RUST, CARGO_TERM_COLOR="never", VERUS_Z3_PATH=str(BIN / "z3"))


def require(condition, message):
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def run(*cmd, cwd=ROOT, code=0, quiet=False):
    print("+", " ".join(map(str, cmd)).replace(str(ROOT), "."), flush=True)
    p = subprocess.run(cmd, cwd=cwd, env=ENV, capture_output=True, timeout=300)
    if not quiet or p.returncode != code:
        for stream in (p.stdout, p.stderr):
            print(stream.decode().replace(str(cwd), ".").replace(str(ROOT), "."), end="")
    print(f"[exit {p.returncode}]", flush=True)
    require(p.returncode == code, f"expected exit {code}")
    return p


def setup():
    TOOLS.mkdir(exist_ok=True)
    run("rustup", "toolchain", "install", RUST, "--profile", "minimal",
        "--component", "rustfmt,clippy", "--no-self-update")
    if not ARCHIVE.exists() or hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() != SHA:
        url = f"https://github.com/verus-lang/verus/releases/download/release/{VERUS}/verus-{VERUS}-{HOST}.zip"
        run("curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL", url, "-o", ARCHIVE)
    require(hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() == SHA, "Verus archive checksum")
    run("unzip", "-qo", ARCHIVE, "-d", TOOLS)
    run(BIN / "verus", "--version")
    run(BIN / "z3", "--version")


def sources():
    for path in sorted(ROOT.iterdir()):
        if path.name in {".git", ".tools", ".evidence", ".obsidian", ".trash", "target", ".DS_Store"}:
            continue
        require(not path.is_symlink(), "symlinks are outside the source format")
        for item in sorted(path.rglob("*")) if path.is_dir() else [path]:
            require(not item.is_symlink(), "symlinks are outside the source format")
            if item.is_file() and item.name != ".DS_Store":
                yield item.relative_to(ROOT)


def digest():
    h = hashlib.sha256()
    for path in sources():
        file = ROOT / path
        h.update(os.fsencode(path) + b"\0")
        h.update(bytes([bool(file.stat().st_mode & 0o111)]))
        h.update(hashlib.sha256(file.read_bytes()).digest())
    print("Source SHA-256", h.hexdigest(), flush=True)
    return h.digest()


def check():
    rustc = run("rustc", "--version")
    require(rustc.stdout.startswith(f"rustc {RUST} ".encode()), "unexpected Rust version")
    run("cargo", "--version")
    run("cargo", "fmt", "--version")
    run("cargo", "clippy", "--version")
    run("cargo", "fmt", "--all", "--", "--check")
    run("cargo", "clippy", "--frozen", "--all-targets", "--", "-D", "warnings")
    run("cargo", "build", "--frozen")
    tests = run("cargo", "test", "--frozen").stdout
    for name in ("own_value", "denials_hide_target_presence", "other_row_cannot_change_result",
                 "allowed_keys_distinguish_missing_from_integer_extremes",
                 "all_matching_byte_pairs_obey_policy_and_preserve_store"):
        require(f"test service::tests::{name} ... ok".encode() in tests.splitlines(), name)


def demo():
    run("cargo", "build", "--frozen")
    result = run("target/debug/kuzelan")
    require(result.stdout == (ROOT / M1 / "demo.expected").read_bytes() and not result.stderr,
            "demo output differs")
    invalid = run("target/debug/kuzelan", "--tenant", "1", code=1)
    require(not invalid.stdout and invalid.stderr == b"The demo takes no arguments.\n",
            "unexpected argument handling")


def prove(cwd=ROOT, negative=False):
    z3 = run(BIN / "z3", "--version")
    require(z3.stdout.startswith(b"Z3 version 4.16.0 "), "unexpected solver")
    p = run(BIN / "verus", "--crate-type", "lib", "--edition=2024", "--no-cheating",
            "--time-expanded", "--output-json", M1 / "src/core.rs", cwd=cwd,
            code=1 if negative else 0, quiet=True)
    print(p.stderr.decode(), end="")
    data = json.loads(p.stdout)
    summary = data["verification-results"]
    print("Verus", data["verus"]["version"], summary)
    require(data["verus"]["version"] == VERUS and data["verus"]["profile"] == "release",
            "unexpected Verus build")
    require(summary["is-verifying-entire-crate"] and not summary["encountered-vir-error"]
            and summary["encountered-error"] == negative
            and summary["success"] == (not negative) and summary["errors"] == int(negative)
            and summary["verified"] == 8 - int(negative), "verification summary")
    results = {f["function"]: f["success"]
               for module in data["times-ms"]["smt"]["smt-run-module-times"]
               for f in module["function-breakdown"]}
    print("Verified functions", dict(sorted(results.items())))
    for name in ("core::read", "core::compare_reads", "core::witnesses"):
        require(results[name] == (not negative or name != "core::read"), name)
    if negative:
        require(b"error: postcondition not satisfied" in p.stderr
                and b"ensures result == policy(*store, context, request)" in p.stderr,
                "wrong proof failure")


def negative_control():
    with tempfile.TemporaryDirectory(prefix="kuzelan-") as folder:
        tmp = Path(folder)
        for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
            shutil.copyfile(ROOT / name, tmp / name)
        shutil.copytree(ROOT / M1, tmp / M1)
        core = tmp / M1 / "src/core.rs"
        source = core.read_bytes()
        original = b"let row = context.caller as usize;"
        require(source.count(original) == 1, "expected one row selection")
        core.write_bytes(source.replace(original, b"let row = 1 - context.caller as usize;"))
        run("cargo", "build", "--frozen", cwd=tmp)
        test = run("cargo", "test", "--frozen", "service::tests::own_value", "--", "--exact",
                   cwd=tmp, code=101)
        require(b"test service::tests::own_value ... FAILED" in test.stdout
                and b"assertion `left == right` failed\n  left: Value(22)\n right: Value(11)" in test.stdout,
                "wrong test failure")
        prove(tmp, negative=True)


def positive():
    check()
    prove()
    demo()


def all_gates():
    positive()
    original = digest()
    negative_control()
    require(digest() == original, "control changed the original source")
    print("Rerunning positive gates on original source", flush=True)
    positive()


if __name__ == "__main__":
    actions = {"setup": setup, "check": check, "demo": demo, "prove": prove,
               "negative-control": negative_control, "all": all_gates}
    parser = argparse.ArgumentParser(prog="./kuzelan m1", description=__doc__)
    parser.add_argument("action", choices=actions)
    action = parser.parse_args().action
    before = digest()
    actions[action]()
    require(digest() == before, "source changed during gate")
    print(f"PASS {action}")
