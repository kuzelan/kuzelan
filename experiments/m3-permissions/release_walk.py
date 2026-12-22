"""Inspect the pinned release kernel from physical RAM. No recipe or debug list."""

from hashlib import sha256

from installed import MASK48, Walker as Memory, pointer
from probe import PAGE, PPTR_BASE, require
import release_layout


# Physical addresses from the selected release kernel ELF. The kernel and host are
# trusted. Snapshot before setup so the old CNode remains observable afterwards.
layout = release_layout.current()
CURRENT = layout.CURRENT
IDLE = layout.IDLE
IDLE_PTR = layout.IDLE_PTR
CURRENT_SC = layout.CURRENT_SC
IDLE_SC = layout.IDLE_SC
ASIDS = layout.ASIDS
HW_ASIDS = layout.HW_ASIDS
IRQ_NODE = layout.IRQ_NODE


class Walker(Memory):
    tcb_offset = 1024

    def _thread(self, role, address, state):
        pa = pointer(address, self.tcb_offset)
        require(pa % 2048 == self.tcb_offset, "release TCB alignment")
        slots = self.slots(pa - self.tcb_offset, 5)
        # Release build has no hardware breakpoint state. The TCB state
        # starts at +0x340, SC pointer at +0x3a0 and IPC address at +0x3b0.
        (vcpu, status, reply, ipc_badge, flags, bound, fault, detail, lookup, guard,
         domain, mcp, priority, sched, yielding, ipc, nxt, prev) = self.words(pa + 0x338, 18)
        require(status & 15 == state and not any((vcpu, reply, ipc_badge, bound, fault,
                detail, lookup, guard, yielding, nxt, prev)), f"{role} state or attachment")
        blocked_on = pointer(status & ~15, 64) if status >> 4 else 0
        require(bool(blocked_on) == (state == 6), "unexpected blocking object")
        if role == "idle":
            require(not slots and sched == IDLE_SC and flags == 1 and not ipc, "idle authority")
        else:
            require(address == PPTR_BASE + pa and not flags, "unexpected user TCB")
            require(set(slots) == {0, 1, 2} and
                    [slots[i]["type"] for i in range(3)] == ["cnode", "vspace", "frame"],
                    f"{role} internal slots")
        sc = pointer(sched, 128)
        period, _, core, owner, donated, ntfn, badge, source = self.words(sc, 8)
        require(owner == address and not (donated or ntfn or source or core), "SC binding")
        refill = self.words(sc + 64, 8)
        require(period == 0 and refill[:4] == (2, 0, 1, 0), "round robin refills")
        sp, pc = self.words(pa + 248, 2)
        return dict(pa=pa, slots=slots, sp=sp, pc=pc, state=state, blocked_on=blocked_on,
                    notification=bound, reply=reply, ipc_buffer=ipc, priority=priority,
                    max_priority=mcp, domain=domain, affinity=core, sc=sc, sc_badge=badge,
                    sc_period_ticks=period, budget_ticks=refill[5] + refill[7],
                    fpu_disabled=bool(flags & 1))

    def _boot_info(self, slots, initialiser):
        require(slots[9]["type"] == "frame", "missing BootInfo")
        info = self.words(slots[9]["pa"], 512)
        first, end = info[21:23]
        require(info[:5] == (0, 0, 1, 0, initialiser["ipc_buffer"])
                and info[5:9] == (end, 1 << 17, 0, 0)
                and info[9] == 19 and 19 < info[10] == first
                and info[11:21] == (16, 18, 0, 0, 0, 0, 17, 0, 18, 19)
                and 0 < end - first <= 230, "release BootInfo ranges")
        for i in range(first, end):
            cap = slots[i]
            pos = 23 + (i - first) * 2
            require(cap["type"] == "untyped" and info[pos] == cap["pa"]
                    and info[pos + 1] == cap["size_bits"] + (cap["device"] << 8)
                    and cap["free_index"] <= 1 << (cap["size_bits"] - 4), "untyped drift")
        return info

    def _asids(self, slots, threads):
        pools = self.words(ASIDS, 128)
        require(pools[0] and not any(pools[1:]), "unexpected ASID pool")
        pool = pointer(pools[0], PAGE)
        require(slots[6] == dict(type="asid_pool", pa=pool), "ASID pool identity")
        # The VMID and its reverse entry are kernel bookkeeping, not a
        # measurement of the live translation registers or TLBs.
        active, vmids = {}, {}
        for i, entry in enumerate(self.words(pool, 512)):
            if entry:
                require(i and entry & 3 == 3 and not entry & (~MASK48 | 0xc00), "malformed ASID")
                active[i] = pointer(entry & ~4095, 8192)
                vmids[entry >> 2 & 255] = i
        reverse = {i: a for i, a in enumerate(self.words(HW_ASIDS, 256)) if a}
        require(len(vmids) == len(active) and vmids == reverse, "VMID mismatch")
        roots = [t["slots"][1] for name, t in threads.items() if name != "idle"]
        require(len(active) == len(roots) and
                active == {r["asid"]: r["pa"] for r in roots}, "ASID binding")
        return active

    def _kernel(self, current, thread):
        require(self.words(CURRENT) == (current,)
                and self.words(IDLE) == (IDLE_PTR,)
                and self.words(CURRENT_SC) == (IDLE_SC if current == IDLE_PTR
                                               else PPTR_BASE + thread["sc"],), "current thread or SC")
        # Neither a runnable peer nor a pending scheduler action at any stop.
        for start, count in layout.QUEUES:
            require(not any(self.words(start, count)), "unexpected scheduler queue")
        require(not self.slots(IRQ_NODE, 256), "unexpected IRQ capability")
        reached = set()
        for pos, links in self.links.items():
            for key, reverse in (("prev", "next"), ("next", "prev")):
                ref = links[key]
                require(not ref or self.links.get(ref, {}).get(reverse) == pos,
                        "broken release MDB link")
            if not links["prev"]:
                while pos:
                    require(pos in self.links and pos not in reached, "invalid release MDB chain")
                    reached.add(pos)
                    pos = self.links[pos]["next"]
        require(len(reached) == len(self.links), "cycle in release MDB")

    def _snapshot(self, threads, boot_root, original, current_role, objects):
        nodes = {boot_root: dict(radix=17, slots=original)}
        spaces = {}
        for role, t in threads.items():
            if role == "idle":
                continue
            cnode, vspace, buffer = (t["slots"][i] for i in range(3))
            if cnode["pa"] not in nodes:
                require(cnode["radix"] == 6, "unexpected new CNode size")
                nodes[cnode["pa"]] = dict(radix=6, slots=self.slots(cnode["pa"], 64))
            require(cnode["guard_bits"] + cnode["radix"] == 64 and not cnode["guard"],
                    "unexpected root guard")
            space = spaces[role] = self.space(vspace["pa"])
            require(buffer["pa"] == space["pages"][t["ipc_buffer"]]["pa"]
                    and buffer["rights"] == ["read", "write"] and not buffer["asid"],
                    "IPC buffer alias")
            for page in space["pages"].values():
                page["sha256"] = sha256(self.fetch(page["pa"], PAGE)).hexdigest()
        for node in nodes.values():
            for cap in node["slots"].values():
                if cap["type"] == "cnode":
                    target = nodes.get(cap["pa"])
                    require(target and target["radix"] == cap["radix"], "unknown CNode")
        current = threads[current_role]
        self._kernel(IDLE_PTR if current_role == "idle" else current["pa"] + PPTR_BASE, current)
        info = self._boot_info(original, threads["initialiser"])
        return dict(threads=threads, cnodes=nodes, spaces=spaces, objects=objects, links=self.links,
                    asids=self._asids(original, threads), first_free=info[5], first_frame=info[9],
                    first_untyped=info[21], boot_root=boot_root, boot_info=info, current=current["pa"])

    def boot(self):
        """Bind the initial TCB and original authority to the pre-setup stop."""
        root = self._thread("initialiser", self.words(CURRENT)[0], 1)
        node = root["slots"][0]
        require(node["radix"] == 17, "boot CNode size")
        slots = self.slots(node["pa"], 1 << 17)
        require(slots[1] == dict(type="tcb", pa=root["pa"]) and slots[2] == node
                and slots[3] == root["slots"][1], "boot identities")
        threads = dict(initialiser=root, idle=self._thread("idle", IDLE_PTR, 7))
        return self._snapshot(threads, node["pa"], slots, "initialiser", {})

    def inventory(self, boot, *, waiting=False):
        """Check release setup retirement, task entry or the subsequent direct wait."""
        original = self.slots(boot["boot_root"], 1 << 17)
        root = boot["threads"]["initialiser"]["pa"]
        children = [c["pa"] for c in original.values() if c["type"] == "tcb" and c["pa"] != root]
        ntfns = [c["pa"] for c in original.values() if c["type"] == "notification"]
        require(len(children) == len(ntfns) == 1, "expected one child and one notification")
        child = children[0] + PPTR_BASE
        threads = dict(initialiser=self._thread("initialiser", root + PPTR_BASE, 0),
                       task=self._thread("task", child, 6 if waiting else 1),
                       idle=self._thread("idle", IDLE_PTR, 7))
        ntfn = ntfns[0]
        words = self.words(ntfn, 5)
        # The queue tail occupies bits 16..63; the head is a separate pointer.
        expected = (child << 16 | 1, child, 0, 0, 0) if waiting else (0,) * 5
        require(words == expected and threads["task"]["blocked_on"] == (ntfn if waiting else 0),
                "unexpected notification state or queue")
        result = self._snapshot(threads, boot["boot_root"], original, "idle" if waiting else "task",
                                {ntfn: words})
        require(result["boot_info"] == boot["boot_info"] and len(result["cnodes"]) == 3,
                "lost setup or substituted BootInfo")
        retired = threads["initialiser"]["slots"][0]["pa"]
        require(result["cnodes"][retired]["slots"] == {1: dict(type="tcb", pa=root)},
                "retired CSpace authority")
        return result
