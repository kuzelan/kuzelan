"""Compare a Microkit generated capDL graph with the M5.0 probe policy.

This reads a *generated* graph, not live installed seL4 state. The latter is
an independent M5 gate. The checked slots and store-frame paths fail closed.
Other frame aliases require the installed-state comparison.
"""

from collections import Counter


class Mismatch(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Mismatch(message)


def inspect(spec, priorities=None):
    if priorities is None:
        priorities = {"A": 1, "B": 1, "service": 2}
    objects = spec["objects"]
    names = {item["name"]: i for i, item in enumerate(objects)}
    require(len(names) == len(objects), "duplicate object name")

    def obj(name, kind):
        require(name in names, f"missing {name}")
        item = objects[names[name]]["object"]
        require(isinstance(item, dict) and set(item) == {kind}, f"wrong type for {name}")
        return item[kind]

    def slots(name, kind):
        entries = obj(name, kind)["slots"]
        result = {entry["slot"]: entry["cap"] for entry in entries}
        require(len(result) == len(entries), f"duplicate slot in {name}")
        return result

    def cap(slots_by_number, slot, kind, owner):
        require(slot in slots_by_number and set(slots_by_number[slot]) == {kind},
                f"{owner} slot {slot}: expected {kind}")
        return slots_by_number[slot][kind]

    store = names.get("frame_mr_store_000000000")
    service_ep = names.get("ep_service")
    require(store is not None and service_ep is not None, "missing store or service endpoint")
    obj("frame_mr_store_000000000", "Frame")
    require(objects[service_ep]["object"] == "Endpoint", "wrong service endpoint type")

    users = {}
    for role, receiver_id in (("A", 3), ("B", 4), ("service", None)):
        priority = priorities[role]
        root = slots(f"cnode_{role}_root", "CNode")
        require(set(root) == {0} and cap(root, 0, "CNode", role)["object"] == names[f"cnode_{role}"],
                f"{role}: unexpected root CSpace")
        cnode = slots(f"cnode_{role}", "CNode")
        expected_slots = {1, 3, 4, 75} if receiver_id is not None else {1, 3, 4}
        require(set(cnode) == expected_slots, f"{role}: unintended CSpace right {sorted(set(cnode) ^ expected_slots)}")
        tcb = obj(f"tcb_{role}", "Tcb")
        extra = tcb["extra"]
        require(extra["resume"] is True and extra["fpu_disabled"] is True
                and extra["prio"] == priority and extra["max_prio"] == priority
                and extra["affinity"] == 0, f"{role}: startup or processor policy")
        bound = {entry["slot"]: entry["cap"] for entry in tcb["slots"]}
        require(len(bound) == len(tcb["slots"]) and set(bound) == {0, 1, 4, 5, 6, 8},
                f"{role}: unaccounted TCB binding")
        require(cap(bound, 0, "CNode", role)["object"] == names[f"cnode_{role}_root"]
                and cap(bound, 1, "PageTable", role)["object"] == names[f"pud_{role}"]
                and cap(bound, 6, "SchedContext", role)["object"] == names[f"sched_context_{role}"],
                f"{role}: wrong TCB roots or scheduling context")
        require(cap(bound, 4, "Frame", role)["object"] == names[f"frame_ipcbuf_{role}"]
                and cap(bound, 5, "Endpoint", role)["object"] == names["ep_fault_monitor"]
                and cap(bound, 8, "Notification", role)["object"] == names[f"ntfn_{role}"],
                f"{role}: wrong IPC, fault or notification binding")
        require(cap(cnode, 3, "PageTable", role)["object"] == names[f"pud_{role}"],
                f"{role}: unexpected VSpace reference")
        fault = cap(bound, 5, "Endpoint", role)
        require(fault["badge"] == {"A": 1, "B": 2, "service": 3}[role]
                and fault["rights"] == dict(read=False, write=True, grant=False, grant_reply=True),
                f"{role}: fault channel rights or badge")
        require(cap(cnode, 4, "Reply", role)["object"] == names[f"reply_{role}"]
                and cap(cnode, 4, "Reply", role)["rights"] ==
                dict(read=False, write=False, grant=False, grant_reply=False),
                f"{role}: reply object rights")
        if receiver_id is None:
            ep = cap(cnode, 1, "Endpoint", role)
            require(ep["object"] == service_ep and ep["badge"] == 0
                    and ep["rights"] == dict(read=True, write=False, grant=False, grant_reply=False),
                    "service: endpoint receive right")
        else:
            ntfn = cap(cnode, 1, "Notification", role)
            require(ntfn["rights"] == dict(read=True, write=False, grant=False, grant_reply=False),
                    f"{role}: unintended notification send right")
            ep = cap(cnode, 75, "Endpoint", role)
            badge = (1 << 63) | receiver_id
            require(ep["object"] == service_ep and ep["badge"] == badge
                    and ep["rights"] == dict(read=False, write=True, grant=False, grant_reply=True),
                    f"{role}: wrong call badge or transfer right")
            require((badge & 0x3f) == receiver_id, f"{role}: masked badge collision")
        users[role] = dict(cnode=cnode, tcb=tcb)

    for role in ("A", "B", "service"):
        visited = set()
        frames = []

        def walk(index):
            require(index not in visited, f"{role}: cyclic or aliased page table")
            visited.add(index)
            item = objects[index]["object"]
            require(set(item) == {"PageTable"}, f"{role}: non-page-table path")
            for entry in item["PageTable"]["slots"]:
                kind, value = next(iter(entry["cap"].items()))
                if kind == "PageTable":
                    walk(value["object"])
                elif kind == "Frame":
                    frames.append(value["object"])
                else:
                    raise Mismatch(f"{role}: unexpected VSpace cap {kind}")

        walk(names[f"pud_{role}"])
        count = Counter(frames)[store]
        require(count == (1 if role == "service" else 0),
                f"{role}: forbidden store mapping or missing service mapping ({count})")
        for role_cap in users[role]["cnode"].values():
            for value in role_cap.values():
                require(value.get("object") != store, f"{role}: direct store capability")

    monitor = slots("cnode_monitor", "CNode")
    require(set(monitor) == {1, 2, 10, 11, 12}
            and cap(monitor, 1, "Endpoint", "monitor") == dict(
                object=names["ep_fault_monitor"], badge=0,
                rights=dict(read=True, write=False, grant=False, grant_reply=False))
            and cap(monitor, 2, "Reply", "monitor") == dict(
                object=names["reply_monitor"],
                rights=dict(read=False, write=False, grant=False, grant_reply=False))
            and all(cap(monitor, slot, "Tcb", "monitor")["object"] == names[f"tcb_{role}"]
                    for slot, role in enumerate(("A", "B", "service"), 10)),
            "monitor: unaccounted TCB or fault control")
    return {"badges": {"A": hex((1 << 63) | 3), "B": hex((1 << 63) | 4)},
            "store_object": store, "monitor_tcb_control": True, "generated_only": True}
