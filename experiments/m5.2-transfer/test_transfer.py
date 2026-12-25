"""Negative controls for the exact no-Grant observation contract."""

from copy import deepcopy
import unittest

from transfer_observe import (A_ISSUE, NONE, PPTR_BASE, REQUEST_TAG, RESPONSE_TAG,
                              Mismatch, validate)


def sample():
    children = {
        "A": {"tcb": 10, "bound_notification": 100,
              "leaf": {1: {"type": "notification", "pa": 100,
                            "badge": 0, "rights": ["receive"]},
                       75: {"type": "endpoint", "pa": 200,
                            "badge": (1 << 63) | 3,
                            "rights": ["send", "grant_reply"]}}},
        "B": {"tcb": 20},
        "service": {"tcb": 30, "leaf": {1: {}, 3: {}, 4: {}}},
        "monitor": {"tcb": 40},
    }
    ingress = [dict(role=role, channel=channel, tag=REQUEST_TAG,
                    word=word, caps_or_badges_0=0,
                    reply_link=[PPTR_BASE + children[role]["tcb"], 0, 0])
               for role, channel, word in (("A", 3, 0), ("B", 4, 1))]
    result = dict(offered_cptr=1,
                  issue=dict(pc=A_ISSUE,
                             registers=[75, REQUEST_TAG | (1 << 7), 0, NONE],
                             offered_cptr=1),
                  authority_after_call=dict.fromkeys(children, True),
                  returns=["A", "B"],
                  client=[2, 75, REQUEST_TAG | (1 << 7), 1,
                          RESPONSE_TAG, 2, 11, NONE],
                  peer=[2, 1, RESPONSE_TAG, 2, 22] + [NONE] * 11,
                  ingress=ingress,
                  trace=[[3, REQUEST_TAG, 0, 0, 0, 1, 2, 11],
                         [4, REQUEST_TAG, 1, 1, 1, 1, 2, 22]])
    return result, {"children": children}


class TransferContract(unittest.TestCase):
    def test_distinct_no_grant_trace(self):
        result, snapshot = sample()
        self.assertIn("NO GRANT", validate(result, snapshot))

    def test_wrong_offered_cap_is_not_credited(self):
        result, snapshot = sample()
        result["offered_cptr"] = 75
        with self.assertRaisesRegex(Mismatch, "offer CPtr 1"):
            validate(result, snapshot)
        result, snapshot = sample()
        result["issue"]["registers"][1] = REQUEST_TAG
        with self.assertRaisesRegex(Mismatch, "raw A syscall"):
            validate(result, snapshot)

    def test_grant_or_delivery_is_not_credited_as_no_grant(self):
        result, snapshot = sample()
        changed = deepcopy(snapshot)
        changed["children"]["A"]["leaf"][75]["rights"].append("grant")
        with self.assertRaisesRegex(Mismatch, "no-Grant"):
            validate(result, changed)
        changed = deepcopy(result)
        changed["ingress"][0]["tag"] |= 1 << 7
        with self.assertRaisesRegex(Mismatch, "delivered tag"):
            validate(changed, snapshot)
        changed = deepcopy(result)
        changed["ingress"][0]["caps_or_badges_0"] = 8
        with self.assertRaisesRegex(Mismatch, "cap word"):
            validate(changed, snapshot)

    def test_wrong_reply_binding_is_not_credited(self):
        result, snapshot = sample()
        result["ingress"][0]["reply_link"][0] += 1
        with self.assertRaisesRegex(Mismatch, "reply target"):
            validate(result, snapshot)


if __name__ == "__main__":
    unittest.main()
