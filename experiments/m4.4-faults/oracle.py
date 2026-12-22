"""Independent M4.4 boundary oracle for observed live debugger traces.

The fixed request and grant fixtures below do not come from HostGate or the
relay. Gate events are evidence of ordering, not authority for the policy.
"""

from collections import Counter

PORT = {"A": 7, "B": 9}
GRANTS = (0x10000, 0x10001, 0x10200, 0x10000, 0x10001,
          0x10001, 0x10200, 0, 0x10000, 0x10100) + (0x10000,) * 12
B0 = (2, 1)
A0 = (2, 0)
A2 = (2, 0x200)
B1 = (2, 0x101)
FIXTURES = {
    "baseline_forward": (("A", A0), ("B", B0), ("A", A2)),
    "baseline_reverse": (("A", A0), ("B", B0), ("A", A2)),
    "same_grant_forward": (("B", B0),) * 10 + (("A", A0), ("B", B0), ("A", A2)),
    "same_grant_reverse": (("B", B0),) * 10 + (("B", B0), ("A", A0), ("A", A2)),
    "restart": (("B", A0), ("B", B0), ("A", A2), ("A", A0), ("B", B1)),
    "service_fault": (("B", B0), ("A", A0)),
    "faults": (("B", B0), ("A", A0), ("B", B0), ("B", B0),
               ("B", B0), ("B", B0), ("B", B0), ("B", B0),
               ("A", A0), ("B", B0)),
}
SEND_FIXTURES = {
    "baseline_forward": (("A", A0, (7, 0, 0)), ("B", B0, (9, 0, 0)),
                         ("A", A2, (7, 0, 1))),
    "baseline_reverse": (("A", A0, (7, 0, 0)), ("B", B0, (9, 0, 0)),
                         ("A", A2, (7, 0, 1))),
    "restart": (("B", A0, (9, 0, 1)), ("B", B0, (9, 0, 0)),
                ("A", A2, (7, 0, 0)), ("A", A0, (7, 0, 1)),
                ("B", B1, (9, 1, 0))),
    "service_fault": (("B", B0, (9, 0, 0)), ("A", A0, (7, 0, 0))),
    "faults": (("B", B0, (9, 0, 0)), ("B", B0, (9, 1, 0)),
               ("A", A0, (7, 0, 0)), ("B", B0, (9, 1, 1)),
               ("B", B0, (9, 2, 0)), ("B", B0, (9, 3, 0)),
               ("B", B0, (9, 3, 1)), ("B", B0, (9, 4, 0)),
               ("B", B0, (9, 5, 0)), ("B", B0, (9, 5, 1)),
               ("A", A0, (7, 0, 1)), ("B", B0, (9, 6, 0))),
}
for _name in ("same_grant_forward", "same_grant_reverse"):
    _pair = (("A", A0, (7, 0, 0)), ("B", B0, (9, 5, 0)))
    if _name.endswith("reverse"):
        _pair = tuple(reversed(_pair))
    SEND_FIXTURES[_name] = tuple(("B", B0, (9, i // 2, i % 2))
                                 for i in range(10)) + _pair + (("A", A2, (7, 0, 1)),)
KINDS = {"observe", "send", "issue", "service_inbox", "dispatch",
         "service_result", "offer", "deliver", "client_write", "receive",
         "reject", "restart", "service_restart", "tick", "drop", "cancel",
         "service_fault", "finish"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def as_route(value):
    check(isinstance(value, dict) and set(value) == {"port", "generation", "id"},
          "missing or malformed route")
    route = tuple(value[k] for k in ("port", "generation", "id"))
    check(all(type(x) is int for x in route), "noninteger route")
    return route


def identity(value, role):
    check(isinstance(value, dict) and value.get("role") == role,
          f"wrong {role} identity")
    for key in ("pid", "socket", "loader", "frame"):
        check(key in value and value[key] is not None, f"missing {role} {key}")
    check(type(value["pid"]) is int and value["pid"] > 0
          and type(value["socket"]) is int and value["socket"] >= 0,
          f"invalid {role} connection")
    check(value.get("port") == PORT.get(role), f"wrong {role} port")
    if role == "service":
        check(value.get("guest_role") == "present", "wrong service image role")
    return value


def policy(role, request, grant):
    if request == B1:
        return 1
    if request not in (A0, B0, A2):
        return 0
    if role == "A" and request == A0 and grant == 0x10000:
        return 0x0b03
    if role == "B" and request == B0 and grant == 0x10001:
        return 0x1603
    if role == "A" and request == A2 and grant == 0x10200:
        return 2
    return 1


def expected_route(name, index, role):
    # Pinned live client has one request slot at a time. B's ten priming calls
    # consume two IDs per boot before the next B-only cold restart.
    if name.startswith("baseline"):
        return (PORT[role], 0, 0 if index < 2 else 1)
    if name.startswith("same_grant"):
        if index < 10:
            return (9, index // 2, index % 2)
        if role == "B":
            return (9, 5, 0)
        return (7, 0, 0 if index in (10, 11) else 1)
    if name == "restart":
        return ((9, 0, 1), (9, 0, 0), (7, 0, 0),
                (7, 0, 1), (9, 1, 0))[index]
    if name == "service_fault":
        return ((9, 0, 0), (7, 0, 0))[index]
    if name == "faults":
        return ((9, 1, 0), (7, 0, 0), (9, 1, 1), (9, 3, 0),
                (9, 3, 1), (9, 4, 0), (9, 5, 0), (9, 5, 1),
                (7, 0, 1), (9, 6, 0))[index]
    raise ValueError("unknown scenario")


def _buffers(value):
    check(isinstance(value, dict) and set(value) == {"A", "B"}
          and all(type(x) is int and 0 <= x < 2**64 for x in value.values()),
          "missing client buffer readback")
    return value


def _snapshot(step):
    snap = step.get("snapshot")
    check(isinstance(snap, dict), "missing gate snapshot")
    check(type(snap.get("tick")) is int and snap["tick"] >= 0, "missing tick")
    gens = snap.get("generations")
    check(isinstance(gens, (tuple, list)) and len(gens) == 2
          and all(type(x) is int and 0 <= x <= 255 for x in gens),
          "missing generation snapshot")
    for field, limit in (("pending", 4), ("dispatched", 4), ("deferred", 3)):
        entries = snap.get(field)
        check(isinstance(entries, (tuple, list)) and len(entries) <= limit,
              f"missing or overflowing {field}")
        check(len({as_route(x) for x in entries}) == len(entries),
              f"duplicate {field}")
    check(set(map(as_route, snap["deferred"])).issubset(
        set(map(as_route, snap["dispatched"]))), "deferred without dispatch")
    check(step.get("queue_depth") == len(snap["deferred"]), "queue count mismatch")
    return snap


def _event(step, action, accepted=True):
    event = step.get("event")
    check(isinstance(event, dict) and event.get("action") == action
          and event.get("accepted") is accepted, f"missing {action} gate event")
    check(event.get("tick") == step["snapshot"]["tick"], "gate tick mismatch")
    if step.get("route") is not None:
        check(as_route(event.get("route")) == as_route(step["route"]),
              f"{action} route mismatch")
    return event


def _write(step, target, data):
    inspection = step.get("inspection")
    check(isinstance(inspection, dict) and isinstance(inspection.get("target"), dict),
          "missing write inspection")
    observed = inspection["target"]
    check(all(observed.get(k) == target[k] for k in ("pid", "socket", "role")),
          "wrong write destination")
    check(tuple(inspection.get("readback", ())) == tuple(data),
          "write readback mismatch")


def verify_scenario(name, scenario):
    check(name in FIXTURES, "unknown scenario")
    check(isinstance(scenario, dict), "missing scenario")
    identities = scenario.get("identities")
    check(isinstance(identities, dict) and set(identities) == {"A", "B", "service"},
          "incomplete VM inventory")
    current = {role: identity(value, role) for role, value in identities.items()}
    check(len({x["pid"] for x in current.values()}) == 3
          and len({x["socket"] for x in current.values()}) == 3,
          "colliding VM identity")
    check(current["service"].get("generation", 0) == 0
          and current["A"].get("generation", 0) == 0,
          "unexpected initial generation")
    calls = scenario.get("calls")
    steps = scenario.get("steps")
    check(isinstance(calls, list) and len(calls) == len(FIXTURES[name]),
          "missing service calls")
    check(isinstance(steps, list) and steps, "missing boundary steps")
    expected_calls = []
    for index, ((role, request), call) in enumerate(zip(FIXTURES[name], calls)):
        route = expected_route(name, index, role)
        epoch = 1 if name == "service_fault" and index == 1 else 0
        grant = GRANTS[index - epoch]
        result = policy(role, request, grant)
        check(call.get("index") == index and call.get("service_epoch") == epoch
              and call.get("role") == role
              and tuple(call.get("request", ())) == request
              and as_route(call.get("route")) == route,
              f"changed request, origin or route at call {index}")
        # The send and service inbox are independent debugger observations.
        # For a restarted B, the step stream below supplies the then-current PID.
        check(tuple(call.get("send", ()))[1:] == request
              and tuple(call.get("inbox", ()))[1:] == (*request, route[0]),
              f"changed request bytes at call {index}")
        expected_service = (scenario.get("service_restarts", [{}])[0].get("new")
                            if epoch else current["service"])
        check(isinstance(expected_service, dict)
              and call["inbox"][0] == expected_service["pid"]
              and tuple(call.get("result", ())) == (index - epoch + 1, result, grant, 22),
              f"wrong service count, grant, store or M1 result at call {index}")
        _buffers(call.get("buffers"))
        expected_calls.append((role, request, route, call))
    if name.startswith("same_grant"):
        check(calls[10]["result"][2] == calls[11]["result"][2] == 0x10000,
              "same-grant control changed")
        check({calls[10]["result"][1], calls[11]["result"][1]} == {0x0b03, 1},
              "request reordering did not preserve results")
    state = {}  # observed route lifecycle, independent of HostGate implementation
    buffers = {"A": 0, "B": 0}
    send_at = 0
    dispatch_at = 0
    by_route = {route: call for _, _, route, call in expected_calls}
    last_tick = 0
    restart_count = 0
    service_restart_count = 0
    observe_count = 0
    rejected = []
    prewrite_guard_seen = False
    delivered = []
    delivered_routes = []
    finished = set()
    dispatch_roles = []
    last_kind = None
    for pos, step in enumerate(steps):
        kind = step.get("kind")
        check(kind in KINDS, f"unknown boundary step {pos}")
        snap = _snapshot(step)
        check(snap["tick"] >= last_tick, "tick moved backward")
        if snap["tick"] > last_tick:
            check(kind == "tick", "missing tick event")
        last_tick = snap["tick"]
        if kind == "restart":
            buffers["B"] = 0  # a cold VM has a new private reply page
        if kind != "client_write":
            check(_buffers(step.get("buffers")) == buffers,
                  f"buffer changed without write at step {pos}")
        route = as_route(step["route"]) if step.get("route") is not None else None
        role = step.get("role")
        if kind == "restart":
            _event(step, "restart_b")
            check(role == "B" and restart_count < len(scenario.get("restarts", [])),
                  "unrecorded B restart")
            record = scenario["restarts"][restart_count]
            old, new = record["old"], record["new"]
            check(old == current["B"] and identity(new, "B") == new
                  and new["pid"] != old["pid"]
                  and new["loader"] == old["loader"]
                  and record.get("generation") == restart_count + 1,
                  "B was not cold-restarted with a new inspection")
            inspection = step.get("inspection")
            check(isinstance(inspection, dict) and inspection.get("old") == old
                  and inspection.get("new") == new and inspection.get("live"),
                  "missing restarted B VM inspection")
            current["B"] = new
            for key in state:
                if key[0] == 9 and state[key] not in ("delivered", "cancelled", "retired"):
                    state[key] = "retired"
            restart_count += 1
        elif kind == "service_restart":
            check(name == "service_fault" and service_restart_count == 0
                  and len(scenario.get("service_restarts", [])) == 1,
                  "unrecorded service restart")
            record = scenario["service_restarts"][0]
            old, new = record["old"], record["new"]
            inspection = step.get("inspection")
            check(old == current["service"] and identity(new, "service") == new
                  and new["pid"] != old["pid"]
                  and new["loader"] == old["loader"]
                  and isinstance(inspection, dict)
                  and inspection.get("old") == old and inspection.get("new") == new
                  and inspection.get("live") and state.get((9, 0, 0)) == "retired",
                  "service-only reboot did not preserve live client identities")
            current["service"] = new
            service_restart_count += 1
        elif kind == "send":
            check(send_at < len(SEND_FIXTURES[name]), "extra client send")
            expected_role, request, expected = SEND_FIXTURES[name][send_at]
            check(role == expected_role and route is None
                  and tuple(step.get("request", ())) == request
                  and tuple(step.get("send", ())) == (current[role]["pid"], *request)
                  and (expected not in by_route or
                       tuple(by_route[expected]["send"]) == tuple(step["send"])),
                  "changed send bytes or source identity")
            _write(step, current[role], (*request, 0))
            check(expected not in state, "reused route without cold restart")
            state[expected] = "sent"
            send_at += 1
        elif kind == "issue":
            _event(step, "issue")
            check(state.get(route) == "sent" and role in PORT
                  and route[0] == PORT[role] and route[1] == current[role].get("generation", 0)
                  and step["event"].get("identity") == {k: current[role][k] for k in ("pid", "socket")},
                  "issue not bound to observed client")
            state[route] = "issued"
        elif kind == "service_inbox":
            check(state.get(route) == "dispatched", "service write before gate dispatch")
            call = by_route.get(route)
            check(call is not None and tuple(step.get("inbox", ())) == tuple(call["inbox"]),
                  "service inbox mismatch")
            _write(step, current["service"], call["inbox"][1:])
            state[route] = "inbox"
        elif kind == "dispatch":
            _event(step, "dispatch")
            check(state.get(route) == "issued" and dispatch_at < len(expected_calls)
                  and route == expected_calls[dispatch_at][2],
                  "dispatch without issued route or wrong service order")
            check(step["event"].get("identity") == {k: current["service"][k]
                  for k in ("pid", "socket")}, "dispatch from wrong service")
            dispatch_at += 1
            state[route] = "dispatched"
            dispatch_roles.append(role)
        elif kind == "service_result":
            check(state.get(route) == "inbox", "result before observed inbox")
            call = by_route.get(route)
            check(call is not None and tuple(step.get("result", ())) == tuple(call["result"])
                  and call["buffers"] == buffers, "changed service result or buffer")
            _write(step, current["service"], call["result"])
            state[route] = "result"
        elif kind == "offer":
            event = _event(step, "offer")
            check(state.get(route) == "result" and event.get("value") is None
                  and event.get("identity") == {k: current["service"][k]
                      for k in ("pid", "socket")},
                  "offer was not from observed service")
            state[route] = "offered"
        elif kind == "deliver":
            event = _event(step, "deliver")
            check(state.get(route) == "offered" and role in PORT
                  and route[0] == PORT[role]
                  and event.get("identity") == {k: current[role][k] for k in ("pid", "socket")}
                  and event.get("value") == by_route[route]["result"][1],
                  "unauthorised or changed delivery")
            state[route] = "authorized"
        elif kind == "client_write":
            check(state.get(route) == "authorized" and role in PORT
                  and route[0] == PORT[role],
                  "client write before gate delivery")
            value = by_route[route]["result"][1]
            _write(step, current[role], (value,))
            buffers[role] = value
            check(_buffers(step.get("buffers")) == buffers, "wrong client buffer")
            state[route] = "written"
        elif kind == "receive":
            check(state.get(route) == "written"
                  and role in PORT and route[0] == PORT[role]
                  and tuple(step.get("receive", ())) == (current[role]["pid"], buffers[role]),
                  "missing client receive")
            state[route] = "delivered"
            delivered.append(role)
            delivered_routes.append(route)
        elif kind == "reject":
            event = step.get("event")
            check(isinstance(event, dict) and event.get("accepted") is False
                  and event.get("tick") == snap["tick"]
                  and event.get("value") is None
                  and (route is None or as_route(event.get("route")) == route),
                  "missing rejection or rejected route mismatch")
            check("inspection" not in step and "inbox" not in step and "receive" not in step
                  and step.get("before_buffers") == buffers and step.get("failure") == event.get("reason"),
                  "rejection wrote a guest or lacks boundary evidence")
            reason = event.get("reason")
            if reason == "id_exhausted":
                check(state.get(route) == "issued", "duplicate issue had no pending route")
            elif reason == "duplicate_reply":
                check(state.get(route) == "offered", "duplicate reply had no first offer")
            elif reason == "wrong_owner":
                check(state.get(route) == "offered", "wrong-owner route was not pending")
            elif reason == "wrong_service":
                check(state.get(route) == "retired" and event.get("action") == "offer"
                      and event.get("identity") == {k: scenario["identities"]["service"][k]
                          for k in ("pid", "socket")},
                      "service-fault dispatch was not retired")
            elif reason == "stale_route":
                check(state.get(route) in ("retired", "delivered")
                      or route[0] not in PORT.values()
                      or route[1] != snap["generations"][0 if route[0] == 7 else 1],
                      "stale rejection did not name a retired route")
            else:
                raise ValueError("unrecognised rejected transfer")
            if (name == "faults" and route == (9, 0, 0)
                    and event.get("action") == "dispatch" and reason == "stale_route"):
                before, after = step.get("service_before"), step.get("service_after")
                check(step.get("prewrite_rejected") is True
                      and isinstance(before, dict) and before == after
                      and isinstance(before.get("inbox"), (tuple, list))
                      and len(before["inbox"]) == 3
                      and type(before.get("counter")) is int,
                      "missing pre-service-write stale request guard")
                prewrite_guard_seen = True
            rejected.append((route, event.get("action"), reason))
        elif kind == "service_fault":
            event = _event(step, "fail_service")
            affected = {r for r, phase in state.items()
                        if phase in ("issued", "inbox", "dispatched", "result", "offered")}
            check(affected == {(9, 0, 0)} and state[(9, 0, 0)] == "offered"
                  and set(map(as_route, event.get("expired", ()))) == affected
                  and event.get("reason") == "service_failed"
                  and event.get("identity") == {k: current["service"][k]
                      for k in ("pid", "socket")},
                  "service failure did not retire both routes")
            inspection = step.get("inspection")
            check(isinstance(inspection, dict) and inspection.get("target") == current["service"]
                  and inspection.get("terminated") is True,
                  "missing actual service VM termination")
            for old in affected:
                state[old] = "retired"
        elif kind == "tick":
            event = _event(step, "advance")
            expired = [as_route(r) for r in event.get("expired", ())]
            for old in expired:
                check(state.get(old) in ("issued", "offered", "dispatched", "result"),
                      "expiration of inactive route")
                state[old] = "retired"
            check(step.get("failure") == ("deadline" if expired else None),
                  "missing tick failure boundary")
        elif kind in ("drop", "cancel"):
            _event(step, kind)
            check(state.get(route) in ("issued", "offered")
                  and role in PORT and route[0] == PORT[role],
                  f"{kind} did not retire a live route")
            state[route] = "retired"
        elif kind == "finish":
            inspection = step.get("inspection")
            target = inspection.get("target") if isinstance(inspection, dict) else None
            check(role in current and isinstance(inspection, dict)
                  and isinstance(target, dict)
                  and all(target.get(k) == current[role].get(k)
                          for k in ("role", "pid", "socket", "loader", "frame", "port"))
                  and target.get("generation") == current[role].get("generation", 0)
                  and inspection.get("done") is True
                  and (role, current[role]["pid"]) not in finished,
                  "missing finished VM inspection")
            finished.add((role, current[role]["pid"]))
        elif kind == "observe":
            event = _event(step, "observe")
            check(role in current and event.get("identity") == {k: current[role][k]
                  for k in ("pid", "socket")}, "wrong observed VM connection")
            inspection = step.get("inspection")
            check(isinstance(inspection, dict) and inspection.get("target") == current[role]
                  and isinstance(inspection.get("live"), dict)
                  and inspection["live"].get("installed") == ["receive"],
                  "missing clean VM boundary inspection")
            observe_count += 1
        pending_now = {r for r, phase in state.items()
                       if phase in ("issued", "inbox", "dispatched", "result", "offered")}
        dispatched_now = {r for r, phase in state.items()
                          if phase in ("dispatched", "inbox", "result", "offered")}
        deferred_now = {r for r, phase in state.items() if phase == "offered"}
        check(set(map(as_route, snap["pending"])) == pending_now
              and set(map(as_route, snap["dispatched"])) == dispatched_now
              and set(map(as_route, snap["deferred"])) == deferred_now,
              "gate snapshot disagrees with observed route lifecycle")
        last_kind = kind
    check(send_at == len(SEND_FIXTURES[name]) and dispatch_at == len(calls),
          "not all sends or calls observed")
    expected_restarts = 6 if name == "faults" else 5 if name.startswith("same_grant") else 1 if name == "restart" else 0
    check(restart_count == len(scenario.get("restarts", [])) == expected_restarts,
          "missing B restart")
    check(observe_count == 3 + expected_restarts + service_restart_count,
          "missing VM observation")
    check(dispatch_roles == [r for r, _ in FIXTURES[name]], "wrong service call order")
    order = scenario.get("order", {})
    check(order.get("dispatch") == dispatch_roles and order.get("delivery") == delivered,
          "claimed order differs from observed order")
    if name.startswith(("baseline", "same_grant")):
        a_route = (7, 0, 0)
        b_route = (9, 5, 0) if name.startswith("same_grant") else (9, 0, 0)
        check(a_route in delivered_routes and b_route in delivered_routes,
              "missing paired reply")
        b_first = delivered_routes.index(b_route) < delivered_routes.index(a_route)
        check(b_first == (name in ("baseline_reverse", "same_grant_forward")),
              "wrong paired reply order")
    if name != "service_fault":
        check([(step.get("kind"), step.get("role")) for step in steps[-3:]]
              == [("finish", "A"), ("finish", "B"), ("finish", "service")]
              and {(role, current[role]["pid"]) for role in current}.issubset(finished),
              "missing terminal VM finishes")
    if name == "restart":
        check(restart_count == 1 and current["A"] == identities["A"]
              and current["service"] == identities["service"],
              "A or service did not survive B restart")
        check(delivered_routes.index((7, 0, 0)) < delivered_routes.index((9, 1, 0))
              and state[(9, 0, 0)] == "retired", "old B reply was not retired")
        check(((9, 0, 0), "offer", "stale_route") in rejected,
              "old reply was not offered and rejected")
    if name == "service_fault":
        check(sum(s.get("kind") == "service_fault" for s in steps) == 1
              and service_restart_count == 1
              and current["A"] == identities["A"] and current["B"] == identities["B"]
              and state[(9, 0, 0)] == "retired"
              and state[(7, 0, 0)] == "delivered"
              and ((9, 0, 0), "offer", "wrong_service") in rejected
              and ((9, 0, 0), "offer", "stale_route") in rejected
              and buffers == {"A": 0x0b03, "B": 0},
              "service recovery did not isolate the stale reply and deliver A0")
    if name == "faults":
        check(prewrite_guard_seen, "missing pre-service-write control")
        check(sum(s.get("kind") == "tick" for s in steps) == 6
              and sum(s.get("kind") == "drop" for s in steps) == 2
              and sum(s.get("kind") == "cancel" for s in steps) == 1,
              "missing loss or cancellation fault")
        required = {(9, 0, 0): "retired", (9, 2, 0): "retired",
                    (9, 3, 1): "retired", (9, 4, 0): "retired",
                    (9, 5, 1): "retired"}
        check(all(state.get(r) == status for r, status in required.items()),
              "fault did not retire its route")
        required_rejections = {
            ((9, 0, 0), "issue", "id_exhausted"),
            ((9, 0, 0), "dispatch", "stale_route"),
            ((9, 0, 0), "offer", "stale_route"),
            ((9, 0, 0), "deliver", "stale_route"),
            ((9, 1, 1), "offer", "duplicate_reply"),
            ((15, 1, 1), "offer", "stale_route"),
            ((9, 255, 1), "offer", "stale_route"),
            ((9, 1, 1), "deliver", "wrong_owner"),
            ((9, 1, 1), "cancel", "stale_route"),
            ((9, 2, 0), "offer", "stale_route"),
            ((9, 3, 1), "offer", "stale_route"),
            ((9, 3, 1), "deliver", "stale_route"),
            ((9, 4, 0), "deliver", "stale_route"),
            ((9, 5, 1), "offer", "stale_route"),
            ((9, 5, 1), "deliver", "stale_route"),
            ((7, 0, 1), "cancel", "stale_route"),
        }
        check(required_rejections.issubset(set(rejected)),
              "missing duplicate, stale or completion-first control")
        check((9, 1, 0) in state and state[(9, 1, 0)] == "delivered"
              and state[(9, 6, 0)] == "delivered", "no recovery after loss")
    guests = scenario.get("guests")
    check(isinstance(guests, dict) and {"A", "B", "service"}.issubset(guests)
          and all(isinstance(guest, dict)
                  and isinstance(guest.get("comparison"), dict)
                  and guest["comparison"].get("installed") == ["receive"]
                  for guest in guests.values()), "missing clean VM records")
    return True


def verify(record):
    check(isinstance(record, dict) and isinstance(record.get("scenarios"), dict)
          and set(record["scenarios"]) == set(FIXTURES), "incomplete M4.4 scenarios")
    for name, scenario in record["scenarios"].items():
        verify_scenario(name, scenario)
    restored = record.get("restoration")
    verify_scenario("baseline_forward", restored)
    first = record["scenarios"]["baseline_forward"]
    check([(x["request"], x["result"]) for x in restored["calls"]]
          == [(x["request"], x["result"]) for x in first["calls"]],
          "clean restoration changed service results")
    check(all(restored["identities"][role]["loader"]
              == first["identities"][role]["loader"]
              for role in ("A", "B", "service")), "restoration changed image")
    check(record.get("rejected") == list(CONTROL_NAMES),
          "missing altered-record controls")
    return True


# Alter copies of *observed* live records, not fixtures generated by HostGate.
# A control counts only when the normal scenario checker rejects the change.
CONTROL_NAMES = (
    "stale accepted", "duplicate client write", "cancelled route pending",
    "grant swap", "queue overflow", "missing boundary", "missing tick",
    "missing B inspection", "wrong destination", "changed request",
    "changed service counter", "changed route", "missing service result",
    "changed service call order", "changed client buffer",
    "cross-client reply write", "cross-client receive", "same-grant reply order",
    "missing fault rejection", "missing finish", "extra installed right",
    "stale final finish generation", "early final finishes",
)


def challenge(record):
    from copy import deepcopy

    scenarios = record["scenarios"]
    rejected = []

    def first(scenario, kind):
        return next(step for step in scenario["steps"] if step["kind"] == kind)

    def control(label, name, change):
        scenario = deepcopy(scenarios[name])
        change(scenario)
        try:
            verify_scenario(name, scenario)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"ineffective altered-record control: {label}")

    def stale(s):
        step = next(x for x in s["steps"] if x["kind"] == "reject"
                    and x["event"]["action"] == "offer")
        step["event"]["accepted"] = True
    control("stale accepted", "restart", stale)

    def duplicate(s):
        steps = s["steps"]
        pos = next(i for i, x in enumerate(steps) if x["kind"] == "receive")
        extra = deepcopy(steps[pos - 1])
        steps.insert(pos + 1, extra)
    control("duplicate client write", "baseline_forward", duplicate)

    def cancelled(s):
        step = first(s, "cancel")
        step["snapshot"]["pending"] = [*step["snapshot"]["pending"],
                                       deepcopy(step["route"])]
    control("cancelled route pending", "faults", cancelled)

    def grant(s):
        s["calls"][10]["result"][2] = 0x10001
    control("grant swap", "same_grant_forward", grant)

    def queue(s):
        first(s, "offer")["queue_depth"] = 4
    control("queue overflow", "faults", queue)

    def missing_boundary(s):
        s["steps"].remove(first(s, "service_inbox"))
    control("missing boundary", "baseline_forward", missing_boundary)

    def missing_tick(s):
        s["steps"].remove(first(s, "tick"))
    control("missing tick", "faults", missing_tick)

    def missing_b(s):
        first(s, "restart").pop("inspection")
    control("missing B inspection", "restart", missing_b)

    def destination(s):
        first(s, "client_write")["inspection"]["target"]["pid"] = 999999
    control("wrong destination", "baseline_forward", destination)

    def request(s):
        s["calls"][0]["request"][1] = 1
    control("changed request", "baseline_forward", request)

    def counter(s):
        s["calls"][0]["result"][0] = 2
    control("changed service counter", "baseline_forward", counter)

    def route(s):
        first(s, "issue")["route"]["generation"] = 1
        first(s, "issue")["event"]["route"]["generation"] = 1
    control("changed route", "baseline_forward", route)

    def missing_result(s):
        s["steps"].remove(first(s, "service_result"))
    control("missing service result", "baseline_forward", missing_result)

    def call_order(s):
        s["calls"][0], s["calls"][1] = s["calls"][1], s["calls"][0]
    control("changed service call order", "baseline_forward", call_order)

    def client_buffer(s):
        first(s, "client_write")["buffers"]["A"] = 999
    control("changed client buffer", "baseline_forward", client_buffer)

    def cross_client_write(s):
        # Keep the entire observed trace self-consistent while A's authorised
        # reply goes to B's actual process, buffer and receive boundary.
        steps = s["steps"]
        pos = next(i for i, x in enumerate(steps)
                   if x["kind"] == "deliver" and x["role"] == "A")
        write, receive = steps[pos + 1:pos + 3]
        check((write["kind"], receive["kind"]) == ("client_write", "receive"),
              "unexpected reply boundary")
        b = s["identities"]["B"]
        value = steps[pos]["event"]["value"]
        write["role"] = receive["role"] = "B"
        write["inspection"]["target"] = deepcopy(b)
        write["buffers"] = receive["buffers"] = {"A": 0, "B": value}
        receive["receive"] = [b["pid"], value]
        for step in steps[pos + 3:]:
            if step["buffers"]["A"] == value:
                step["buffers"]["A"] = 0
            if step["kind"] == "deliver" and step["role"] == "B":
                step["buffers"]["B"] = value
        for call in s["calls"]:
            if call["buffers"]["A"] == value:
                call["buffers"]["A"] = 0
        s["order"]["delivery"] = ["B", "B", "A"]
    control("cross-client reply write", "baseline_forward", cross_client_write)

    def cross_client_receive(s):
        receive = first(s, "receive")
        receive["role"] = "B"
        receive["receive"] = [s["identities"]["B"]["pid"], 0]
        s["order"]["delivery"][0] = "B"
    control("cross-client receive", "baseline_forward", cross_client_receive)

    def same_grant_order(s):
        steps = s["steps"]
        pos = max(i for i, x in enumerate(steps)
                  if x["kind"] == "deliver" and x["role"] == "B")
        b_block, a_block = steps[pos:pos + 3], steps[pos + 3:pos + 6]
        check([x["kind"] for x in a_block] == ["deliver", "client_write", "receive"],
              "unexpected same-grant reply boundary")
        b_route = b_block[0]["route"]
        a_value, b_value = a_block[0]["event"]["value"], b_block[0]["event"]["value"]
        for step in a_block:
            step["snapshot"]["pending"] = [b_route]
            step["snapshot"]["dispatched"] = [b_route]
            step["snapshot"]["deferred"] = [b_route]
            step["queue_depth"] = 1
        for step in b_block:
            step["snapshot"]["pending"] = []
            step["snapshot"]["dispatched"] = []
            step["snapshot"]["deferred"] = []
            step["queue_depth"] = 0
        for step, buffers in zip(a_block + b_block,
                                 ({"A": 0, "B": 0}, {"A": a_value, "B": 0},
                                  {"A": a_value, "B": 0}, {"A": a_value, "B": 0},
                                  {"A": a_value, "B": b_value},
                                  {"A": a_value, "B": b_value})):
            step["buffers"] = buffers
        steps[pos:pos + 6] = a_block + b_block
        s["order"]["delivery"][-3:-1] = ["A", "B"]
    control("same-grant reply order", "same_grant_forward", same_grant_order)

    def missing_rejection(s):
        s["steps"].remove(next(x for x in s["steps"] if x["kind"] == "reject"
                               and as_route(x["route"]) == (9, 2, 0)
                               and x["event"]["action"] == "offer"))
    control("missing fault rejection", "faults", missing_rejection)

    def missing_finish(s):
        s["steps"] = [x for x in s["steps"] if x["kind"] != "finish"]
    control("missing finish", "baseline_forward", missing_finish)

    def extra_right(s):
        for step in s["steps"]:
            if step["kind"] == "observe":
                step["inspection"]["live"]["installed"] = ["receive", "send"]
        for guest in s["guests"].values():
            guest["comparison"]["installed"] = ["receive", "send"]
    control("extra installed right", "baseline_forward", extra_right)

    def stale_finish_generation(s):
        b_finish = [x for x in s["steps"] if x["kind"] == "finish"
                    and x["role"] == "B"][-1]
        b_finish["inspection"]["target"]["generation"] = 0
    control("stale final finish generation", "restart", stale_finish_generation)

    def early_finishes(s):
        finishes = s["steps"][-3:]
        s["steps"] = s["steps"][:-3]
        for step in finishes:
            step["buffers"] = {"A": 0, "B": 0}
        s["steps"][3:3] = finishes
    control("early final finishes", "baseline_forward", early_finishes)
    check(tuple(rejected) == CONTROL_NAMES, "incomplete altered-record controls")
    return rejected
