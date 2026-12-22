"""Reconcile capDL with the independently walked kernel graph on the quiet M2 target."""

from collections import defaultdict

from probe import PAGE, PPTR_BASE, require

ROLES = {"task": "tcb_kuzelan_boot", "monitor": "tcb_monitor"}


def setup_caps(live):
    root = live["threads"]["initialiser"]["slots"][0]
    return live["cnodes"][root["pa"]]["slots"]


def originals(spec, live):
    """Resolve names via original caps in BootInfo slot order, never report addresses."""
    setup = setup_caps(live)
    result = {}
    first = live["first_frame"] + (spec["frame_va"] - spec["initialiser_start"]) // PAGE
    for name, obj in spec["objects"].items():
        slot = first + obj["index"] if "index" in obj else live["first_free"] + obj["orig_slot"]
        cap = setup[slot]
        kind = "vspace" if obj.get("is_root") else obj["type"]
        require(cap["type"] == kind, f"original cap type for {name}")
        if "index" in obj:
            require(cap["pa"] == obj["pa"], f"embedded frame identity for {name}")
        if kind == "cnode":
            require(cap["radix"] == obj["radix"] and cap["guard"] == cap["guard_bits"] == 0,
                    f"original CNode for {name}")
        if kind == "sched_context":
            require(cap["size_bits"] == obj["size_bits"], f"SC size for {name}")
        result[name] = cap["pa"]
    require(len(result) == len(set(result.values())) == 34, "missing or conflated object")
    return result


def check_setup(live):
    """Account for boot-only authority and every mapped cap still held by setup."""
    setup = setup_caps(live)
    root = live["threads"]["initialiser"]
    require(root["slots"][0]["guard_bits"] == 47 and root["slots"][0]["guard"] == 0
            and root["slots"][0]["radix"] == 17, "setup CSpace shape")
    expected = {1: "tcb", 2: "cnode", 3: "vspace", 4: "irq_control", 5: "asid_control",
                6: "asid_pool", 9: "frame", 10: "frame", 11: "domain", 14: "sched_context",
                15: "smc", 16: "page_table", 17: "page_table", 18: "sched_control"}
    expected.update(dict.fromkeys(range(19, 111), "frame"))
    expected.update(dict.fromkeys(range(111, 167), "untyped"))
    require({i: c["type"] for i, c in setup.items() if i < 167} == expected, "boot slots")
    require(set(setup) - expected.keys() == set(range(167, 193)) | set(range(195, 209)),
            "unexpected retained setup slot")
    require(setup[1]["pa"] == root["pa"] and setup[2] == root["slots"][0]
            and setup[3] == root["slots"][1] and dict(setup[10], asid=0) == root["slots"][2]
            and setup[14]["pa"] == root["sc"], "boot authority")
    require(setup[189]["rights"] == ["receive", "send"] and setup[189]["badge"] == 0
            and all(setup[i]["rights"] == ["grant"] for i in (190, 191))
            and setup[192]["rights"] == ["receive", "send", "grant", "grant_reply"]
            and setup[192]["badge"] == 0 and setup[208] == live["threads"]["task"]["slots"][3],
            "retained communication rights")
    for i in (169, 170):
        require(live["asids"].get(setup[i]["asid"]) == setup[i]["pa"], "wrong VSpace ASID")
    frames, tables = set(), set()
    for role, space in live["spaces"].items():
        thread = live["threads"][role]
        root_cap = thread["slots"][1]
        asid = root_cap["asid"]
        pages = space["pages"]
        ipc = thread["slots"][2]
        require(ipc["pa"] == pages[thread["ipc_buffer"]]["pa"] and not ipc["asid"]
                and ipc["va"] == (thread["ipc_buffer"] if role == "initialiser" else 0), "IPC alias")
        for va, page in pages.items():
            frames.add((asid, va, page["pa"]))
        for pa, table in space["tables"].items():
            if pa != root_cap["pa"]:
                tables.add((asid, table["va"], pa))
    mapped = set()
    for slot, cap in setup.items():
        if cap["type"] == "frame":
            require(cap["rights"] == ["read", "write"], "frame cap rights")
            if 19 <= slot <= 110:
                require(cap["pa"] == setup[19]["pa"] + PAGE * (slot - 19), "boot image order")
                if slot != 22:
                    require(cap["va"] == 0x200000 + PAGE * (slot - 19)
                            and cap["asid"] == setup[3]["asid"], "boot image mapping")
            if cap["asid"]:
                mapped.add((cap["asid"], cap["va"], cap["pa"]))
            else:
                require(slot in {22, 171, 172, 173, 174, 175} and cap["va"] == 0,
                        "unexpected unmapped frame")
    require(len(mapped) == 106 and mapped == frames, "retained frame caps disagree with page walk")
    require(setup[9]["va"] == 0x25d000 and setup[10]["va"] == 0x25c000
            and setup[9]["asid"] == setup[10]["asid"] == setup[3]["asid"]
            and all(not setup[i]["asid"] for i in (22, 171, 172, 173, 174, 175)),
            "setup frame inventory")
    require({(c["asid"], c["va"], c["pa"]) for c in setup.values()
             if c["type"] == "page_table"} == tables, "retained page table caps")
    pages = live["spaces"]["initialiser"]["pages"]
    require(set(pages) == set(range(0x200000, 0x25e000, PAGE)) - {0x203000},
            "initialiser mapping range")
    for va, page in pages.items():
        rights = ["read", "write", "execute"] if va < 0x25c000 else ["read", "write"]
        require(page["rights"] == rights and page["cached"], f"initialiser page {va:#x}")
    require(len(live["cnodes"]) == 4 and len(live["asids"]) == 3, "extra root")


def check_runtime(live, addresses):
    """Resolve bound objects and reverse references at task entry."""
    t = live["threads"]
    objects = live["objects"]
    task, monitor = t["task"]["pa"] + PPTR_BASE, t["monitor"]["pa"] + PPTR_BASE
    ntfn = addresses["ntfn_kuzelan_boot"]
    ep = addresses["ep_fault_monitor"]
    require(t["task"]["notification"] == ntfn and objects[ntfn] == (0, 0, 0, task, 0),
            "bound notification")
    require(t["monitor"]["blocked_on"] == ep and objects[ep] == (monitor | 2, monitor),
            "monitor fault receive queue")
    require(t["monitor"]["reply"] == addresses["reply_monitor"]
            and objects[addresses["reply_monitor"]] == (monitor, 0, 0)
            and objects[addresses["reply_kuzelan_boot"]] == (0, 0, 0), "reply association")
    for role, thread in t.items():
        if role != "monitor":
            require(not thread["blocked_on"] and not thread["reply"], f"{role} unexpected IPC")
        if role != "task":
            require(not thread["notification"], f"{role} unexpected notification")
    require(t["initialiser"]["state"] == 0, "initialiser active")


def installed_view(spec, live, addresses):
    """Rebuild the two child graphs using physical identities resolved via original slots."""
    names = {pa: name for name, pa in addresses.items()}
    objects = spec["objects"]

    def reference(cap):
        name = names[cap["pa"]]
        obj = objects[name]
        kind = "vspace" if obj.get("is_root") else obj["type"]
        require(cap["type"] == kind, f"wrong capability type for {name}")
        if kind == "cnode":
            require(cap["radix"] == obj["radix"], f"CNode size for {name}")
        if kind == "vspace":
            require(live["asids"][cap["asid"]] == cap["pa"], "wrong VSpace ASID")
        return dict(target=name, **{k: cap[k] for k in ("rights", "badge", "guard", "guard_bits") if k in cap})

    cnodes = {}
    for pa, node in live["cnodes"].items():
        if pa != live["threads"]["initialiser"]["slots"][0]["pa"]:
            cnodes[names[pa]] = {str(i): reference(c) for i, c in node["slots"].items()}
    threads, mappings = {}, {}
    for role, name in ROLES.items():
        t = live["threads"][role]
        require(t["pa"] == addresses[name], f"{role} TCB identity")
        slots = t["slots"]
        caps = {"0": reference(slots[0]), "1": reference(slots[1]), "4": reference(slots[2]),
                "6": dict(target=names[t["sc"]])}
        caps["4"]["cached"] = live["spaces"][role]["pages"][t["ipc_buffer"]]["cached"]
        if 3 in slots:
            caps["5"] = reference(slots[3])
        if t["notification"]:
            # Binding retains an object pointer, not a badged CSpace capability.
            caps["8"] = dict(target=names[t["notification"]])
        threads[role] = caps
        entry = live["entry"][role]
        require(all(objects[name][k] == entry[k] for k in ("pc", "sp")), f"{role} entry")
        require(all(objects[name][k] == t[k] for k in ("ipc_buffer", "priority", "max_priority",
                                                       "affinity", "fpu_disabled"))
                and (objects[name]["domain"] or 0) == t["domain"]
                and objects[name]["resume"], f"{role} thread attributes")
        sc = objects[caps["6"]["target"]]
        require(sc["badge"] == t["sc_badge"] and sc["period"] == sc["budget"]
                and t["sc_period_ticks"] == 0 and t["budget_ticks"] == sc["budget"] * 62500 // 1000,
                f"{role} scheduling context")
        space = live["spaces"][role]
        expected_tables = {}

        def visit(table, shift, va):
            expected_tables[addresses[table]] = dict(shift=shift, va=va)
            if shift > 12:
                for slot, ref in objects[table]["slots"].items():
                    visit(ref["target"], shift - 9, va | (int(slot) << shift))

        visit(caps["1"]["target"], 30, 0)
        require(space["tables"] == expected_tables, f"{role} page table topology")
        mappings[role] = {}
        for va, page in space["pages"].items():
            target = names[page["pa"]]
            frame = objects[target]
            require(frame["type"] == "frame", "mapping to non-frame")
            if "sha256" in frame:
                require(page["sha256"] == frame["sha256"], f"{target} page contents")
            mappings[role][str(va)] = dict(target=target, cached=page["cached"], rights=page["rights"])
    return dict(cnodes=cnodes, threads=threads, mappings=mappings)


def embedded_view(spec):
    nodes = {n: obj["slots"] for n, obj in spec["objects"].items() if obj["type"] == "cnode"}
    threads = {role: spec["objects"][name]["slots"].copy() for role, name in ROLES.items()}
    bound = threads["task"]["8"]
    require(bound["rights"] == ["receive"] and bound["badge"] == 0, "binding cap")
    threads["task"]["8"] = dict(target=bound["target"])
    return dict(cnodes=nodes, threads=threads, mappings=spec["mappings"])


def aliases(live):
    by_frame = defaultdict(list)
    for role, space in live["spaces"].items():
        for va, page in space["pages"].items():
            by_frame[page["pa"]].append(dict(role=role, va=va, rights=page["rights"]))
    return {pa: paths for pa, paths in by_frame.items() if len(paths) > 1}
