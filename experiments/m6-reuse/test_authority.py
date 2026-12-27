"""Offline controls for the contract comparison. No image is booted."""

import copy
import json
from pathlib import Path
import runpy
import unittest

from authority import differences, named

HERE = Path(__file__).resolve().parent
CONTRACT = json.loads((HERE / "contract.json").read_text())
CALL_B = "endpoint to service, badge 0x8000000000000004, rights send, grant_reply"
CALL_A = CALL_B.replace("0004", "0003")


class Differences(unittest.TestCase):
    def setUp(self):
        self.actual = dict(slots=copy.deepcopy(CONTRACT["slots"]), store=[
            dict(holder="service", address="0x40000000", rights=["read", "write"])])
        self.a = self.actual["slots"]["A"]

    def expect(self, *lines):
        self.assertEqual(differences(CONTRACT, self.actual), list(lines))

    def test_unchanged(self):
        self.expect()

    def test_extra_slot_with_other_badge(self):
        self.a["76"] = copy.deepcopy(self.actual["slots"]["B"]["75"])
        self.expect(f"A slot 76: unlisted {CALL_B}")

    def test_missing_slot(self):
        del self.a["75"]
        self.expect(f"A slot 75: missing {CALL_A}")

    def test_wrong_badge(self):
        self.a["75"]["badge"] = "0x8000000000000004"
        self.expect(f"A slot 75: expected {CALL_A}; found {CALL_B}")

    def test_extra_right(self):
        self.a["75"]["rights"] = ["send", "grant", "grant_reply"]
        self.expect(f"A slot 75: expected {CALL_A}; found "
                    + CALL_A.replace("send", "send, grant"))

    def test_wrong_object(self):
        self.a["3"]["object"] = "B"
        self.expect("A slot 3: expected vspace to A; found vspace to B")

    def test_wrong_type(self):
        self.a["4"] = dict(type="tcb", object="unknown 0x60000400")
        self.expect("A slot 4: expected reply to A, rights none; found tcb to unknown 0x60000400")

    def test_unknown_object_is_reported(self):
        cap = dict(type="endpoint", pa=0x60001000, badge=5, rights=["send"])
        self.a["76"] = named(cap, {("notification", 0x60001000): "A"})
        self.expect("A slot 76: unlisted endpoint to unknown 0x60001000, badge 0x5, rights send")

    def test_extra_store_holder(self):
        self.actual["store"].append(dict(holder="monitor", address="0x500000", rights=["read"]))
        self.expect("monitor: unlisted store mapping at 0x500000, rights read")

    def test_wrong_store_rights(self):
        self.actual["store"][0]["rights"] = ["read"]
        self.expect("service: unlisted store mapping at 0x40000000, rights read",
                    "service: missing store mapping at 0x40000000, rights read, write")

    def test_missing_identity_is_refused(self):
        check_identity = runpy.run_path(str(HERE / "run.py"))["check_identity"]
        check_identity(CONTRACT["identity"])
        for name in CONTRACT["identity"]:
            rest = {key: value for key, value in CONTRACT["identity"].items() if key != name}
            with self.subTest(name), self.assertRaises(ValueError):
                check_identity(rest)


if __name__ == "__main__":
    unittest.main()
