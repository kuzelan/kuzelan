"""Offline checks or live peer-progress trial on the pinned M5.1 image."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def check():
    subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", "test_progress"],
                   cwd=HERE, check=True)


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m5.5", description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--record", help="pinned M5.1 evidence directory for all")
    args = parser.parse_args()
    if args.action == "check":
        check()
        return
    if not args.record:
        parser.error("all requires --record")
    check()
    from progress import observe
    from variant import build
    evidence_root = ROOT / ".evidence/m55-progress"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    try:
        m51_path = Path(args.record).resolve()
        build_record = build(m51_path, evidence)
        result = observe(evidence, build_record, m51_path)
        (evidence / "record.json").write_text(json.dumps(result, indent=2) + "\n")
        print("PASS M5.5 instrumented replay checks; acceptance open",
              evidence.relative_to(ROOT))
        print("B0 issue-to-receipt sampled ticks",
              result["clean"]["b_issue_to_receipt_sampled_ticks"],
              result["restored"]["b_issue_to_receipt_sampled_ticks"])
        for boot in ("clean", "restored"):
            observation = result[boot]
            print(f"{boot} strict control failed (expected): "
                  + "; ".join(observation["strict_failures"]))
            for period, verdict in observation["sampled_period_verdicts"].items():
                print(f"{boot} {period}-period sampled debugger threshold: "
                      f"{'MET' if verdict['threshold_met'] else 'EXCEEDED'} "
                      f"({observation['b_issue_to_receipt_sampled_ticks']} / "
                      f"{verdict['limit_ticks']} ticks)")
    except Exception as exc:
        (evidence / "failure.txt").write_text(f"{type(exc).__name__}: {exc}\n")
        raise


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M5.5: {exc}")
