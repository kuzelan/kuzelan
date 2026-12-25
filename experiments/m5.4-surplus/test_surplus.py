"""Offline failure controls for the M5.4 surplus-right observer."""

import copy
import unittest

from surplus import Mismatch, generated_delta, installed_delta, require_rejection


def graph():
    return {"objects": [
        {"name": "ntfn_service", "object": "Notification"},
        {"name": "cnode_A", "object": {"CNode": {"size_bits": 9, "slots": [
            {"slot": 1, "cap": {"Notification": {"object": 0, "badge": 0,
                "rights": {"read": True, "write": False, "grant": False, "grant_reply": False}}}},
        ]}}},
    ]}


def snapshot():
    return {"children": {
        "A": {"leaf": {1: {"type": "notification", "pa": 123,
                              "badge": 0, "rights": ["receive"]}},
              "bound_notification": 123},
        "service": {"bound_notification": 456, "leaf": {}},
    }, "store_frame": 789}


class SurplusControls(unittest.TestCase):
    def setUp(self):
        self.clean = graph()
        self.changed = copy.deepcopy(self.clean)
        self.changed["objects"][1]["object"]["CNode"]["slots"].append({
            "slot": 11, "cap": {"Notification": {"object": 0, "badge": 8,
                "rights": {"read": False, "write": True, "grant": False,
                           "grant_reply": False}}}})
        self.base = snapshot()
        self.live = copy.deepcopy(self.base)
        self.live["children"]["A"]["leaf"][11] = {
            "type": "notification", "pa": 456, "badge": 8, "rights": ["send"]}

    def test_only_named_generated_surplus(self):
        self.assertEqual(generated_delta(self.clean, self.changed)["slot"], 11)
        for corrupt in (lambda x: x["objects"][1]["object"]["CNode"].update(size_bits=8),
                        lambda x: x["objects"][1]["object"]["CNode"]["slots"][-1]["cap"]["Notification"].update(badge=9),
                        lambda x: x["objects"][1]["object"]["CNode"]["slots"][-1]["cap"]["Notification"]["rights"].update(grant=True)):
            bad = copy.deepcopy(self.changed)
            corrupt(bad)
            with self.assertRaises(Mismatch):
                generated_delta(self.clean, bad)
        with self.assertRaises(Mismatch):
            generated_delta(self.clean, self.clean)

    def test_only_named_installed_surplus(self):
        self.assertEqual(installed_delta(self.base, self.live)["badge"], 8)
        for corrupt in (lambda x: x["children"]["A"]["leaf"][11].update(badge=9),
                        lambda x: x["children"]["A"]["leaf"][11].update(pa=999),
                        lambda x: x["children"]["A"]["leaf"][11].update(rights=["receive", "send"]),
                        lambda x: x.update(store_frame=999)):
            bad = copy.deepcopy(self.live)
            corrupt(bad)
            with self.assertRaises(Mismatch):
                installed_delta(self.base, bad)
        with self.assertRaises(Mismatch):
            installed_delta(self.base, self.base)

    def test_wrong_rejection_reason_is_not_credit(self):
        self.assertEqual(require_rejection(Mismatch("A: unintended installed CSpace authority"),
                                           "A: unintended installed CSpace authority"),
                         "A: unintended installed CSpace authority")
        with self.assertRaises(Mismatch):
            require_rejection(Mismatch("boot timed out"),
                              "A: unintended installed CSpace authority")


if __name__ == "__main__":
    unittest.main()
