"""Check the M4.2 service input and denial policy."""

import argparse
import json
from pathlib import Path
import tempfile

import host


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m4.2", description=__doc__)
    parser.add_argument("action", choices=("check", "host"))
    action = parser.parse_args().action
    record = host.run(full=action != "check")
    directory = Path(tempfile.mkdtemp(dir=host.ROOT / ".evidence/m4.2"))
    path = directory / "ingress.json"
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"PASS M4.2 {action}. Evidence: {path.relative_to(host.ROOT)}")


if __name__ == "__main__":
    main()
