"""Exercise the comparison separately from the real guest controls planned for M3.3."""

from copy import deepcopy
import json
from pathlib import Path
import unittest

from policy import check_regression, differences, expected, kernel_profile, reconcile, vspace_operations
from probe import require
from reconcile import aliases, setup_caps


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.contract = json.loads(Path(__file__).with_name("contract.json").read_bytes())

    def test_policy_scope(self):
        graph = expected(self.contract)
        self.assertEqual(list(map(len, graph["mappings"].values())), [5, 8])
        self.assertEqual(graph["cnodes"]["cnode_kuzelan_boot"]["1"]["rights"], ["receive"])
        self.assertNotIn("8", graph["threads"]["task"])

    def test_unreviewed_policy(self):
        self.contract["edges"].append(self.contract["edges"][0])
        with self.assertRaisesRegex(ValueError, "duplicate edge"):
            expected(self.contract)
        self.contract["unlisted"] = "allow"
        with self.assertRaisesRegex(ValueError, "policy defaults"):
            expected(self.contract)

    def test_missing_extra_changed(self):
        self.assertEqual(differences({"a": 0, "b": 1}, {"b": 2, "c": 0}), [
            dict(path="/a", expected=0, actual=None),
            dict(path="/b", expected=1, actual=2),
            dict(path="/c", expected=None, actual=0)])

    def test_physical_alias_even_with_different_va(self):
        frame = dict(pa=4096, rights=["read"])
        live = dict(spaces=dict(task=dict(pages={0: frame}), monitor=dict(pages={8192: frame})))
        self.assertEqual(len(aliases(live)[4096]), 2)
        live["spaces"]["monitor"]["pages"][8192] = dict(frame, pa=8192)
        self.assertEqual(aliases(live), {})

    def test_operations_depend_on_task_vspace_cap(self):
        view = expected(self.contract)
        self.assertEqual(vspace_operations(view), {"task/3": [
            "ARMVSpaceClean_Data", "ARMVSpaceInvalidate_Data",
            "ARMVSpaceCleanInvalidate_Data", "ARMVSpaceUnify_Instruction"]})
        del view["cnodes"]["cnode_kuzelan_boot"]["3"]
        self.assertEqual(vspace_operations(view), {})

    def test_unknown_kernel(self):
        with self.assertRaisesRegex(ValueError, "unsupported profile"):
            kernel_profile("")


def challenge(contract, spec, live, header):
    """Change copies of the decoded records. Demand the intended failure each time."""
    def check(change, reason):
        image, guest = deepcopy(spec), deepcopy(live)
        change(image, guest)
        try:
            diff = reconcile(contract, image, guest, header)
            check_regression(diff, image)
        except ValueError as exc:
            require(reason in str(exc), f"wrong rejection for {reason}: {exc}")
        else:
            raise ValueError(f"missed synthetic change: {reason}")

    def leaf(guest):
        root = guest["threads"]["task"]["slots"][0]["pa"]
        child = guest["cnodes"][root]["slots"][0]["pa"]
        return guest["cnodes"][child]["slots"]

    def shared_error(image, guest):
        image["objects"]["cnode_kuzelan_boot"]["slots"]["1"]["rights"].append("send")
        leaf(guest)[1]["rights"].append("send")

    def image_only(image, guest):
        image["objects"]["cnode_monitor"]["slots"]["1"]["rights"].append("send")

    def extra_cap(image, guest):
        leaf(guest)[511] = leaf(guest)[1]

    def change_page(image, guest):
        guest["spaces"]["monitor"]["pages"][0x201000]["rights"].append("write")

    check(shared_error, "policy_to_embedded drift")
    check(image_only, "/cnodes/cnode_monitor/1/rights")
    check(extra_cap, "/cnodes/cnode_kuzelan_boot/511")
    check(change_page, "/mappings/monitor/2101248/rights")
    check(lambda i, g: g["threads"]["monitor"]["slots"][0].update(guard=1),
          "/threads/monitor/0/guard")
    check(lambda i, g: setup_caps(g).pop(208), "unexpected retained setup slot")
    check(lambda i, g: g["threads"]["initialiser"].update(state=1), "initialiser active")
    check(lambda i, g: g["threads"]["task"].update(notification=0), "bound notification")
    check(lambda i, g: g["spaces"]["task"]["pages"][0x201000].update(sha256=""), "page contents")
    check(lambda i, g: g["spaces"]["initialiser"]["pages"].pop(0x252000), "retained frame caps")
    check(lambda i, g: g["asids"].update({2: 0}), "wrong VSpace ASID")
    check_regression(reconcile(contract, spec, live, header), spec)
