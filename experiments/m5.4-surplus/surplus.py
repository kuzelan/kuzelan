"""M5.4 exact surplus-right comparison on the pinned M5.1 image.

installed_surplus is the M5.0 installed decoder with only A slot 11 admitted
and checked as a send-only, badge-8 cap to the service notification. The
M5.1 source manifest pins the original decoder used for the strict rejection.
"""

from copy import deepcopy
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments/m5.0-layout"))
from observe import (CURRENT, ENTRY, PPTR_BASE, Walker, check_layout, pointer)
from policy import Mismatch, require


def require_rejection(error, marker):
    require(isinstance(error, Mismatch) and marker in str(error),
            f"wrong rejection reason: {error}")
    return str(error)


def generated_delta(clean, changed):
    """Compare complete generated graphs, admitting only named A slot 11."""
    baseline = deepcopy(changed)
    objects = baseline["objects"]
    names = {item["name"]: i for i, item in enumerate(objects)}
    require(len(names) == len(objects) and "cnode_A" in names
            and "ntfn_service" in names, "missing generated object")
    cnode = objects[names["cnode_A"]]["object"]["CNode"]
    entries = [item for item in cnode["slots"] if item["slot"] == 11]
    require(len(entries) == 1, "missing or duplicate generated A slot 11")
    expected = {"slot": 11, "cap": {"Notification": {
        "object": names["ntfn_service"], "badge": 8,
        "rights": {"read": False, "write": True, "grant": False,
                   "grant_reply": False}}}}
    require(entries[0] == expected, "wrong generated A notification send cap")
    cnode["slots"].remove(entries[0])
    require(baseline == clean, "generated graph has another difference")
    return {"role": "A", "slot": 11, "target": "ntfn_service",
            "badge": 8, "rights": ["send"]}


def installed_delta(clean, changed):
    """Compare complete decoded installed states, admitting only named cap."""
    expected = deepcopy(clean)
    service = expected["children"]["service"]
    cap = {"type": "notification", "pa": service["bound_notification"],
           "badge": 8, "rights": ["send"]}
    require(11 not in expected["children"]["A"]["leaf"],
            "clean A already holds surplus slot")
    expected["children"]["A"]["leaf"][11] = cap
    require(changed == expected, "installed state has another difference")
    return {"role": "A", "slot": 11, "target_pa": cap["pa"],
            "badge": 8, "rights": ["send"]}


# Exact installed decoder copied from M5.0 observe.py at the M5.1 source pin.
# Differences are the A leaf slot set and its named target/badge/rights check.
def installed_surplus(remote, expected_states=None, priorities=None):
    """Decode effective kernel caps and mappings before the first resume."""
    if priorities is None:
        priorities = {"A": 1, "B": 1, "service": 2}
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        walker = Walker(remote.read)
        walker.tcb_offset = 1024
        initialiser = pointer(walker.words(CURRENT)[0], 1024)
        init_slots = walker.slots(initialiser - 1024, 5)
        require(init_slots[0]["type"] == "cnode" and init_slots[0]["radix"] == 17,
                "unexpected initialiser CSpace")
        boot_root = init_slots[0]["pa"]
        original = walker.slots(boot_root, 1 << 17)
        tcbs = {slot: cap["pa"] for slot, cap in original.items() if cap["type"] == "tcb"}
        require(tcbs.get(1) == initialiser and len(tcbs) == 5,
                "missing or excess initialiser/child TCB")
        children = {}
        for slot, tcb in tcbs.items():
            if slot == 1:
                continue
            internal = walker.slots(tcb - 1024, 5)
            require({0, 1, 2}.issubset(internal)
                    and [internal[i]["type"] for i in range(3)] ==
                    ["cnode", "vspace", "frame"], "unexpected child TCB roots")
            fields = walker.words(tcb + 0x338, 18)
            state, flags, maximum, priority, sched, ipc = (
                fields[1], fields[4], fields[11], fields[12], fields[13], fields[15])
            sp, pc = walker.words(tcb + 248, 2)
            require((state in (0, 2) or priority == 255 and state == 3)
                    and sp == 0xffffffe000 and pc == ENTRY
                    and priority == maximum and ipc == 0xfffffff000,
                    "child was runnable or unfinished before start_threads")
            require(fields[2] == state
                    and not any(fields[i] for i in (0, 3, 6, 7, 8, 9, 10, 14))
                    and (state == 2 or not any(fields[i] for i in (16, 17))),
                    "child retains an unexpected TCB attachment or fault")
            sc = pointer(sched, 128)
            period, _, core, owner, donated, ntfn, _, source = walker.words(sc, 8)
            refill = walker.words(sc + 64, 8)
            require(core == 0 and owner == PPTR_BASE + tcb
                    and not any((donated, ntfn, source)), "wrong scheduling authority")
            root = internal[0]
            root_caps = walker.slots(root["pa"], 1 << root["radix"])
            if priority == 255:
                require(flags == 0 and fields[5] == 0 and root["radix"] == 9
                        and set(internal) == {0, 1, 2}
                        and set(root_caps) == {1, 2, 10, 11, 12},
                        "unexpected monitor authority")
                role = "monitor"
                leaf = root_caps
                leaf_root = None
            else:
                require(flags == 1 and fields[5] != 0
                        and set(internal) == {0, 1, 2, 3}
                        and internal[3]["type"] == "endpoint"
                        and root["radix"] == 6 and set(root_caps) == {0},
                        "unexpected user root authority or FPU")
                child_root = root_caps[0]
                require(child_root["type"] == "cnode" and child_root["radix"] == 9,
                        "unexpected user leaf CNode")
                leaf = walker.slots(child_root["pa"], 1 << child_root["radix"])
                leaf_root = child_root
                if 75 not in leaf:
                    role = "service"
                else:
                    require(leaf[75]["type"] == "endpoint",
                            "unexpected client call cap")
                    role = {3: "A", 4: "B"}.get(leaf[75]["badge"] & 63)
                    require(role is not None, "unexpected installed call badge")
                require(priority == priorities[role], f"{role}: wrong priority")
            require(role not in children, "duplicate installed role")
            space = walker.space(internal[1]["pa"])["pages"]
            require(space[ipc]["pa"] == internal[2]["pa"]
                    and space[ipc]["rights"] == ["read", "write"],
                    "IPC buffer mismatch")
            children[role] = dict(tcb=tcb, original_slot=slot, state=state,
                                  priority=priority,
                                  fpu_disabled=bool(flags & 1), root=root, leaf=leaf,
                                  leaf_root=leaf_root,
                                  vspace=internal[1], ipc_frame=internal[2]["pa"],
                                  fault_cap=internal.get(3),
                                  bound_notification=pointer(fields[5], 64) if fields[5] else 0,
                                  space=space, period_ticks=period,
                                  sched_context=sc,
                                  budget_ticks=refill[5])
        require(set(children) == {"A", "B", "service", "monitor"},
                "incomplete installed role set")
        expected = expected_states or dict.fromkeys(children, 0)
        require(all(child["state"] in (allowed if isinstance(allowed, tuple) else (allowed,))
                    for role, child in children.items()
                    for allowed in (expected[role],)),
                "unexpected child states at setup stop")
        a, b, service, monitor = (children[x] for x in ("A", "B", "service", "monitor"))
        notifications = {cap["pa"] for cap in original.values()
                         if cap["type"] == "notification"}
        require(len(notifications) == 3
                and {a["bound_notification"], b["bound_notification"],
                     service["bound_notification"]} == notifications
                and not monitor["bound_notification"],
                "unaccounted bound notification")
        require(a["leaf"].get(11) == dict(type="notification",
                pa=service["bound_notification"], badge=8, rights=["send"]),
                "A: wrong surplus notification send cap")
        endpoint = service["leaf"][1]
        require(set(service["leaf"]) == {1, 3, 4}
                and endpoint["type"] == "endpoint" and endpoint["rights"] == ["receive"]
                and endpoint["badge"] == 0, "wrong service receive authority")
        for role, child, badge in (("A", a, 3), ("B", b, 4)):
            leaf = child["leaf"]
            require(set(leaf) == ({1, 3, 4, 11, 75} if role == "A" else {1, 3, 4, 75})
                    and leaf[1]["type"] == "notification"
                    and leaf[1]["pa"] == child["bound_notification"]
                    and leaf[1]["rights"] == ["receive"]
                    and leaf[3] == child["vspace"]
                    and leaf[4]["type"] == "reply" and not leaf[4]["rights"],
                    f"{role}: unintended installed CSpace authority")
            call = leaf[75]
            require(call == dict(type="endpoint", pa=endpoint["pa"],
                                 badge=(1 << 63) | badge,
                                 rights=["send", "grant_reply"]),
                    f"{role}: wrong installed call cap")
        require(service["leaf"][3] == service["vspace"]
                and service["leaf"][4]["type"] == "reply"
                and not service["leaf"][4]["rights"],
                "service: unexpected VSpace or reply authority")
        require(set(monitor["leaf"]) == {1, 2, 10, 11, 12}
                and monitor["leaf"][1]["pa"] != endpoint["pa"]
                and {monitor["leaf"][n]["pa"] for n in (10, 11, 12)}
                == {a["tcb"], b["tcb"], service["tcb"]},
                "monitor: unexpected TCB or endpoint authority")
        require(all(children[role]["fault_cap"] ==
                    dict(type="endpoint", pa=monitor["leaf"][1]["pa"],
                         badge=badge, rights=["send", "grant_reply"])
                    for role, badge in (("A", 1), ("B", 2), ("service", 3))),
                "user fault endpoint binding mismatch")
        store = service["space"].get(0x40000000)
        require(store is not None and store["rights"] == ["read", "write"],
                "service store missing or wrong rights")
        require(all(store["pa"] not in [page["pa"] for page in children[role]["space"].values()]
                    for role in ("A", "B", "monitor")),
                "forbidden installed store frame alias")
        require(len({child["ipc_frame"] for child in children.values()}) == 4,
                "shared IPC buffer")
        check_layout(children)
        require(all(child["period_ticks"] == 625000 and child["budget_ticks"] == 62500
                    for child in (a, b, service)), "wrong client or service budgets")
        return dict(initialiser=initialiser, boot_root=boot_root, children=children,
                    store_frame=store["pa"], endpoint=endpoint["pa"])
    finally:
        remote.ok("Qqemu.PhyMemMode:0")
