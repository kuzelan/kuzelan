"""Build and observe a continuous-A-spin, icount-timed M5.5 control."""

import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "observe", "all"))
    parser.add_argument("--record", required=True, help="pinned M5.1 record")
    parser.add_argument("--m40", required=True, help="matching M4.0 source-build record")
    parser.add_argument("--sdk-archive", help="local pinned Microkit SDK archive")
    parser.add_argument("--rustup-home", help="local pinned Rust toolchain home")
    parser.add_argument("--cargo-home", help="local Cargo cache home")
    args = parser.parse_args()
    from build import build, verify, sha
    evidence_root = ROOT / ".evidence/m55-icount"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    try:
        built = build(args.record, args.m40, args.sdk_archive,
                      args.rustup_home, args.cargo_home, evidence)
        if args.action in ("observe", "all"):
            header = Path("/opt/homebrew/include/qemu-plugin.h")
            if not header.is_file() or sha(header) != "335d4e472067e914add598b60d1f7cf0dc029cd48f62f66656d6a88c54d8d9f9":
                raise ValueError("pinned QEMU plugin header missing or changed")
            clang = subprocess.run(["clang", "--version"], check=True, timeout=10,
                                   capture_output=True, text=True).stdout.splitlines()[0]
            glib = subprocess.run(["pkg-config", "--modversion", "glib-2.0"],
                                  check=True, timeout=10, capture_output=True,
                                  text=True).stdout.strip()
            if clang != "Apple clang version 21.0.0 (clang-2100.4.1.1)" or glib != "2.90.1":
                raise ValueError("pinned QEMU plugin compiler or GLib changed")
            plugin = evidence / "icount.dylib"
            compile_command = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror",
                               "-dynamiclib", "-fPIC",
                               "-Wl,-undefined,dynamic_lookup",
                               "-I/opt/homebrew/include",
                               "-I/opt/homebrew/include/glib-2.0",
                               "-I/opt/homebrew/lib/glib-2.0/include",
                               "-o", str(plugin), str(HERE / "icount.c")]
            subprocess.run(compile_command, check=True, timeout=30)
            spec = importlib.util.spec_from_file_location("m55_continuous_observer",
                                                        HERE / "observe.py")
            observer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(observer)
            result = observer.observe(evidence, built, plugin)
            result["plugin_compile_command"] = compile_command
            result["plugin_header_sha256"] = sha(header)
            result["plugin_compiler"] = clang
            result["glib_version"] = glib
            verify(evidence, built, args.record, args.m40,
                   args.sdk_archive or ROOT / ".tools/m2/sdk.tar.gz")
            (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
            if args.action == "all" and not result["virtual_time_bound_verified"]:
                raise ValueError("post-Yield timer bracket unverified; no virtual-time progress bound")
            if args.action == "all" and not result["stress_competing_execution_verified"]:
                raise ValueError("stress A execution inside B call unverified")
            print(result["status"])
        print("Evidence", evidence.relative_to(ROOT))
    except Exception as exc:
        (evidence / "failure.txt").write_text(f"{type(exc).__name__}: {exc}\n")
        raise


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(f"FAIL M5.5 icount: {exc}")
