"""Synthetic controls for the independent M4.4 boundary oracle."""

from copy import deepcopy
import unittest

import oracle


def sample():
    identities = {
        role: dict(role=role, pid=pid, socket=socket, loader=role,
                   frame=0x1000 + pid, port=oracle.PORT.get(role), generation=0,
                   **({"guest_role": "present"} if role == "service" else {}))
        for role, pid, socket in (("A", 101, 11), ("B", 202, 22),
                                  ("service", 303, 33))
    }
    scenario = dict(identities=identities, calls=[], steps=[],
                    guests={role: {"comparison": {"installed": ["receive"]}}
                            for role in identities},
                    order={"dispatch": [], "delivery": []}, restarts=[])
    buffers = {"A": 0, "B": 0}
    active = set()
    deferred = set()
    dispatched = set()

    def step(kind, role=None, route=None, event=None, **extra):
        snap = dict(tick=0, generations=(0, 0), observations=(),
                    pending=[dict(zip(("port", "generation", "id"), r)) for r in sorted(active)],
                    dispatched=[dict(zip(("port", "generation", "id"), r)) for r in sorted(dispatched)],
                    deferred=[dict(zip(("port", "generation", "id"), r)) for r in sorted(deferred)],
                    retired=[], exhausted_b=False)
        item = dict(kind=kind, role=role, route=route, event=event, snapshot=snap,
                    buffers=dict(buffers), queue_depth=len(deferred), **extra)
        scenario["steps"].append(item)
        return item

    def gate(action, route, who, value=None):
        return dict(action=action, accepted=True, tick=0, reason=action,
                    route=route, identity={k: identities[who][k] for k in ("pid", "socket")},
                    value=value, expired=(), role=who)

    for role in ("service", "A", "B"):
        step("observe", role, event=gate("observe", None, role),
             inspection=dict(target=identities[role], live={"installed": ["receive"]}))

    # All three calls complete in fixture order. This tests the boundary joins,
    # then mutations change one observed fact at a time.
    for i, (role, request) in enumerate(oracle.FIXTURES["baseline_forward"]):
        route_tuple = oracle.expected_route("baseline_forward", i, role)
        route = dict(zip(("port", "generation", "id"), route_tuple))
        grant = oracle.GRANTS[i]
        value = oracle.policy(role, request, grant)
        send = [identities[role]["pid"], *request]
        inbox = [identities["service"]["pid"], *request, route["port"]]
        result = [i + 1, value, grant, 22]
        step("send", role, None, request=list(request), send=send,
             inspection=dict(target={k: identities[role][k] for k in
                                     ("pid", "socket", "role")},
                             readback=[*request, 0]))
        active.add(route_tuple)
        step("issue", role, route, gate("issue", route, role))
        dispatched.add(route_tuple)
        step("dispatch", role, route, gate("dispatch", route, "service"))
        step("service_inbox", role, route, inbox=inbox,
             inspection=dict(target={k: identities["service"][k] for k in
                                     ("pid", "socket", "role")}, readback=inbox[1:]))
        step("service_result", role, route, result=result,
             inspection=dict(target={k: identities["service"][k] for k in
                                     ("pid", "socket", "role")}, readback=result))
        deferred.add(route_tuple)
        step("offer", role, route, gate("offer", route, "service"))
        deferred.remove(route_tuple)
        active.remove(route_tuple)
        dispatched.remove(route_tuple)
        step("deliver", role, route, gate("deliver", route, role, value))
        buffers[role] = value
        step("client_write", role, route,
             inspection=dict(target={k: identities[role][k] for k in
                                     ("pid", "socket", "role")}, readback=[value]))
        step("receive", role, route, receive=[identities[role]["pid"], value])
        scenario["calls"].append(dict(index=i, service_epoch=0, role=role, request=list(request),
            route=route, send=send, inbox=inbox, result=result,
            buffers=dict({"A": 0, "B": 0})))
        # The service-result buffer is the state before this call's delivery.
        previous = {"A": 0, "B": 0}
        for call in scenario["calls"][:-1]:
            previous[call["role"]] = call["result"][1]
        scenario["calls"][-1]["buffers"] = previous
        scenario["order"]["dispatch"].append(role)
        scenario["order"]["delivery"].append(role)
    for role in ("A", "B", "service"):
        step("finish", role, inspection=dict(target=deepcopy(identities[role]), done=True))
    return scenario


class OracleTests(unittest.TestCase):
    def test_good_boundary_trace(self):
        self.assertTrue(oracle.verify_scenario("baseline_forward", sample()))

    def test_altered_records_rejected(self):
        changes = {
            "stale accepted": lambda x: x["steps"][4]["route"].update(generation=1),
            "duplicate write": lambda x: x["steps"].insert(12, deepcopy(x["steps"][10])),
            "grant swap": lambda x: x["calls"][1]["result"].__setitem__(2, 0x10000),
            "queue overflow": lambda x: x["steps"][8].__setitem__("queue_depth", 4),
            "missing boundary": lambda x: x["steps"].pop(5),
            "missing tick": lambda x: x["steps"][0]["snapshot"].__setitem__("tick", None),
            "wrong destination": lambda x: x["steps"][10]["inspection"]["target"].__setitem__("pid", 202),
            "changed request": lambda x: x["calls"][0]["request"].__setitem__(1, 1),
            "changed inbox": lambda x: next(s for s in x["steps"] if s["kind"] == "service_inbox")["inbox"].__setitem__(2, 1),
            "service write before dispatch": lambda x: x["steps"].__setitem__(slice(5, 7), list(reversed(x["steps"][5:7]))),
            "missing service result": lambda x: x["steps"].pop(7),
            "missing B inspection": lambda x: x["steps"][2].pop("inspection"),
            "cancelled route pending": lambda x: x["steps"].insert(
                9, dict(deepcopy(x["steps"][8]), kind="cancel",
                        event=dict(deepcopy(x["steps"][8]["event"]),
                                   action="cancel", reason="cancelled"))),
        }
        for label, change in changes.items():
            with self.subTest(label=label):
                altered = sample()
                change(altered)
                with self.assertRaises(ValueError):
                    oracle.verify_scenario("baseline_forward", altered)

    def test_write_and_receive_route_owner(self):
        def first(scenario, kind):
            return next(step for step in scenario["steps"] if step["kind"] == kind)

        wrong_write = sample()
        write = first(wrong_write, "client_write")
        write["role"] = "B"
        write["inspection"]["target"] = wrong_write["identities"]["B"]
        with self.assertRaisesRegex(ValueError, "client write before gate delivery"):
            oracle.verify_scenario("baseline_forward", wrong_write)

        wrong_receive = sample()
        receive = first(wrong_receive, "receive")
        receive["role"] = "B"
        receive["receive"] = [wrong_receive["identities"]["B"]["pid"], 0]
        wrong_receive["order"]["delivery"][0] = "B"
        with self.assertRaisesRegex(ValueError, "missing client receive"):
            oracle.verify_scenario("baseline_forward", wrong_receive)

    def test_finish_and_receive_only_rights_required(self):
        changes = {
            "no finishes": lambda s: s.__setitem__(
                "steps", [x for x in s["steps"] if x["kind"] != "finish"]),
            "wrong finish generation": lambda s: next(x for x in s["steps"]
                if x["kind"] == "finish" and x["role"] == "B")["inspection"][
                    "target"].__setitem__("generation", 1),
            "live extra right": lambda s: next(x for x in s["steps"]
                if x["kind"] == "observe")["inspection"]["live"].__setitem__(
                    "installed", ["receive", "send"]),
            "guest extra right": lambda s: s["guests"]["A"]["comparison"].__setitem__(
                "installed", ["receive", "send"]),
        }
        for label, change in changes.items():
            with self.subTest(label=label):
                scenario = sample()
                change(scenario)
                with self.assertRaises(ValueError):
                    oracle.verify_scenario("baseline_forward", scenario)

    def test_final_finishes_must_follow_requests(self):
        scenario = sample()
        finishes = scenario["steps"][-3:]
        scenario["steps"] = scenario["steps"][:-3]
        for step in finishes:
            step["buffers"] = {"A": 0, "B": 0}
        scenario["steps"][3:3] = finishes
        with self.assertRaisesRegex(ValueError, "missing terminal VM finishes"):
            oracle.verify_scenario("baseline_forward", scenario)


if __name__ == "__main__":
    unittest.main()
