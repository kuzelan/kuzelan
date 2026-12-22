"""Check the M4.2 service input and denial policy."""

import argparse
import json
from pathlib import Path
import runpy
import tempfile

import host


def build_sources(m3):
    paths = [host.HERE / name for name in ("roles.py", "service.rs", "service.ld")]
    return {**m3["source_hashes"](), **host.inputs(),
            **{str(p.relative_to(host.ROOT)): host.sha256(p.read_bytes()).hexdigest() for p in paths}}


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m4.2", description=__doc__)
    parser.add_argument("action", choices=("check", "host", "build"))
    action = parser.parse_args().action
    record = host.run(full=action != "check")
    directory = Path(tempfile.mkdtemp(dir=host.ROOT / ".evidence/m4.2"))
    if action == "build":
        m3 = runpy.run_path(str(host.HERE.parent / "m3-permissions/run.py"))
        m2 = runpy.run_path(str(m3["BOOT_RUNNER"]))
        import roles
        before = build_sources(m3)
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            roles.checked(m2, Path(tmp))
        host.require(before == build_sources(m3), "build sources changed")
        record.update(build_sources=before, runtime=roles.PINS)
    path = directory / "ingress.json"
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"PASS M4.2 {action}. Evidence: {path.relative_to(host.ROOT)}")


if __name__ == "__main__":
    main()
