"""Check the M4.2 service input and denial policy."""

import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

import host


def build_sources():
    paths = [host.HERE / name for name in ("roles.py", "service.rs", "service.ld", "guests.py",
                                           "relay.py", "oracle.py", "m4_2_helpers.py", "misbinding.py")]
    return {**host.inputs(),
            **{str(p.relative_to(host.ROOT)): host.sha256(p.read_bytes()).hexdigest() for p in paths}}


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m4.2", description=__doc__)
    parser.add_argument("action", choices=("check", "host", "build", "all", "misbind"))
    action = parser.parse_args().action
    record = host.run(full=action != "check")
    directory = Path(tempfile.mkdtemp(dir=host.ROOT / ".evidence/m4.2"))
    if action in ("build", "all", "misbind"):
        sys.path.insert(0, str(host.HERE.parent / "m3-permissions"))
        before = build_sources()
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            work = Path(tmp)
            if action in ("all", "misbind"):
                sys.path.insert(0, str(host.HERE.parent / "m4.0-platform"))
                import probe_guest
                from m4_2_helpers import evidence
                record["live"] = evidence(probe_guest, work, misbind=action == "misbind")
            else:
                m2 = runpy.run_path(str(host.HERE.parent / "m2-microkit-boot/run.py"))
                import roles
                roles.checked(m2, work)
        host.require(before == build_sources(), "build sources changed")
        import roles
        record.update(build_sources=before, runtime=roles.PINS)
    path = directory / "ingress.json"
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"PASS M4.2 {action}. Evidence: {path.relative_to(host.ROOT)}")


if __name__ == "__main__":
    main()
