"""Run the bounded M4.4 host gate and live three-VM fault experiment."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M42 = HERE.parent / "m4.2-enforcement"
sys.path.insert(0, str(M42))
sys.path.insert(0, str(HERE))


def sources():
    import host
    paths = sorted((*M42.glob("*.py"), *M42.glob("*.rs"), *M42.glob("*.ld"),
                    *HERE.glob("*.py")))
    return {**host.inputs(), **{str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest()
                              for p in paths}}


def offline():
    suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or not result.testsRun:
        raise ValueError("M4.4 offline gate failed")
    return result.testsRun


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m4.4", description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    action = parser.parse_args().action
    (ROOT / ".evidence/m4.4").mkdir(parents=True, exist_ok=True)
    before = sources()
    record = dict(sources=before, offline_tests=offline())
    if action == "all":
        import host
        record["m42"] = host.run(full=True)
        sys.path.insert(0, str(HERE.parent / "m3-permissions"))
        sys.path.insert(0, str(HERE.parent / "m4.0-platform"))
        import probe_guest
        from m4_2_helpers import evidence
        def m44_exchange(*args):
            import live  # Guest observers require the source-built layout selection first.
            return live.exercise(*args)
        directory = Path(tempfile.mkdtemp(dir=ROOT / ".evidence/m4.4"))
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            record["live"] = evidence(probe_guest, Path(tmp), exchange=m44_exchange)
        (directory / "candidate.json").write_text(json.dumps(
            dict(status="unverified", **record), indent=2, sort_keys=True) + "\n")
        import oracle
        exchanges = record["live"]["exchanges"]
        exchanges["rejected"] = oracle.challenge(exchanges)
        oracle.verify(exchanges)
    else:
        directory = Path(tempfile.mkdtemp(dir=ROOT / ".evidence/m4.4"))
    if sources() != before:
        raise ValueError("M4.4 source changed during run")
    path = directory / "faults.json"
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"PASS M4.4 {action}. Evidence: {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
