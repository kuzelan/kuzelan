"""Build and observe a continuous-A-spin, guest-timed M5.5 control."""

import argparse
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "access", "all"))
    parser.add_argument("--record", required=True, help="pinned M5.1 record")
    parser.add_argument("--m40", required=True, help="matching M4.0 source-build record")
    parser.add_argument("--sdk-archive", help="local pinned Microkit SDK archive")
    parser.add_argument("--rustup-home", help="local pinned Rust toolchain home")
    parser.add_argument("--cargo-home", help="local Cargo cache home")
    args = parser.parse_args()
    from build import build, verify
    evidence_root = ROOT / ".evidence/m55-continuous"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    try:
        built = build(args.record, args.m40, args.sdk_archive,
                      args.rustup_home, args.cargo_home, evidence)
        if args.action in ("access", "all"):
            spec = importlib.util.spec_from_file_location("m55_continuous_observer",
                                                        HERE / "observe.py")
            observer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(observer)
            access = observer.probe_access(evidence, built)
            access["build_sha256"] = observer.sha(evidence / "build.json")
            access["loader_sha256"] = built["artifacts"]["clean"]["loader.img"]
            (evidence / "access.json").write_text(json.dumps(access, indent=2) + "\n")
            verify(evidence, built, args.record, args.m40,
                   args.sdk_archive or ROOT / ".tools/m2/sdk.tar.gz")
            if args.action == "all":
                if not access["accessible"]:
                    raise ValueError("EL0 CNTVCT access unverified; no guest-timed progress trial")
                result = observer.observe(evidence, built)
                verify(evidence, built, args.record, args.m40,
                       args.sdk_archive or ROOT / ".tools/m2/sdk.tar.gz")
                (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
                print("M5.5 continuous observation", result["status"])
            else:
                print("M5.5 guest timer access", access["status"])
        print("Evidence", evidence.relative_to(ROOT))
    except Exception as exc:
        (evidence / "failure.txt").write_text(f"{type(exc).__name__}: {exc}\n")
        raise


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(f"FAIL M5.5 continuous: {exc}")
