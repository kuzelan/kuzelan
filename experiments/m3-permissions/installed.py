"""Read the pinned AArch64 MCS kernel at one stop. No capDL or policy input."""

from hashlib import sha256
import struct

from probe import CURRENT, PAGE, PA_MASK, PPTR_BASE, ram, require

# Pinned ELF symbol locations and DWARF offsets are documented in verification/M3.
IDLE = 0x6003D510
ASIDS = 0x6003C500
IRQ_NODE = 0x6003E000
MASK48 = (1 << 48) - 1


def pointer(value, size):
    """Idle TCB/SC use kernel ELF addresses. Other objects use the direct window."""
    offset = 0xFF60000000 if 0xFFC0000000 <= value < 0xFFC0258000 else PPTR_BASE
    pa = value - offset
    require(pa % size == 0, "unaligned kernel pointer")
    return ram(pa, size)


def flags(bits, names):
    return [name for index, name in names if bits & (1 << index)]


def capability(low, high, *, tcb_offset=2048):
    """Decode the two words of an occupied slot. Reject unsupported encodings."""
    tag = low >> 59
    body = low & ((1 << 59) - 1)
    if tag == 10:
        radix = body >> 47 & 63
        require(radix in (6, 9, 17), "unsupported radix")
        return dict(type="cnode", pa=pointer((body & (MASK48 >> 1)) << 1, 32 << radix),
                    guard=high, guard_bits=body >> 53, radix=radix)
    if tag == 9:
        require(body == 1 << 58 and high >> 48, "invalid VSpace")
        return dict(type="vspace", pa=pointer(high & MASK48, 8192), asid=high >> 48)
    if tag == 1:
        require(body >> 57 == 0 and body & 127 == 0, "unsupported frame")
        vm = body >> 7 & 3
        require(vm in (1, 3), "unsupported frame access")
        return dict(type="frame", pa=pointer(high & MASK48, PAGE), asid=high >> 48,
                    va=body >> 9 & MASK48, rights=["read", "write"] if vm == 1 else ["read"])
    if tag == 3:
        require(body >> 48 == 1 and body & 0xfffff == 0, "invalid page table")
        return dict(type="page_table", pa=pointer(high & MASK48, PAGE),
                    asid=high >> 48, va=body & MASK48)
    if tag == 6:
        return dict(type="notification", pa=pointer(body & ((1 << 57) - 1), 64),
                    badge=high, rights=flags(body, [(58, "receive"), (57, "send")]))
    if tag == 4:
        return dict(type="endpoint", pa=pointer(body & ((1 << 55) - 1), 16),
                    badge=high, rights=flags(body, [(56, "receive"), (55, "send"),
                                                   (57, "grant"), (58, "grant_reply")]))
    if tag == 8:
        require(body & ((1 << 58) - 1) == 0, "unsupported reply")
        return dict(type="reply", pa=pointer(high, 32), rights=flags(body, [(58, "grant")]))
    if tag == 12:
        require(high == 0, "invalid thread cap")
        return dict(type="tcb", pa=pointer(body, tcb_offset))
    if tag == 22:
        size = high >> 10 & 63
        require(body == 0 and high & 1023 == 0 and size in (7, 8), "unsupported SC")
        return dict(type="sched_context", pa=pointer(high >> 16, 1 << size), size_bits=size)
    if tag == 2:
        bits = high & 63
        address = body - PPTR_BASE
        require(4 <= bits <= 40 and 0 <= address < 1 << 40 and address % (1 << bits) == 0
                and high & 0xff80 == 0, "invalid untyped")
        return dict(type="untyped", pa=address, size_bits=bits, device=bool(high & 64),
                    free_index=high >> 16)
    if tag == 13:
        require(high == 0 and body >> 37 == 0, "unsupported ASID pool")
        return dict(type="asid_pool", pa=pointer(body << 11, PAGE))
    singleton = {11: "asid_control", 14: "irq_control", 20: "domain",
                 24: "sched_control", 25: "smc"}
    require(tag in singleton and not body and not high, f"unknown or invalid cap type {tag}")
    return dict(type=singleton[tag])


class Walker:
    tcb_offset = 2048  # Debug profile, overridden by the release walker.

    def __init__(self, read):
        self.read = read
        self.remaining = 6 * 1024 * 1024
        self.links = {}

    def fetch(self, pa, size):
        ram(pa, size)
        self.remaining -= size
        require(self.remaining >= 0, "snapshot budget exceeded")
        data = bytearray()
        while len(data) < size:
            n = min(size - len(data), 896)  # hex reply below debugger packet limit
            part = self.read(pa + len(data), n)
            require(len(part) == n, "short snapshot read")
            data.extend(part)
        return data

    def words(self, pa, count=1):
        return struct.unpack(f"<{count}Q", self.fetch(pa, count * 8))

    def slots(self, pa, count):
        caps = {}
        for i, (x, y, prev, nxt) in enumerate(struct.iter_unpack("<QQQQ", self.fetch(pa, count * 32))):
            if x or y or prev or nxt:
                pos = pa + 32 * i
                caps[i] = capability(x, y, tcb_offset=self.tcb_offset)
                self.links[pos] = dict(prev=pointer(prev, 32) if prev else 0,
                                       next=pointer(nxt & ~3, 32) if nxt & ~3 else 0,
                                       revocable=bool(nxt & 2), first_badged=bool(nxt & 1))
        return caps

    def space(self, root):
        pages, tables = {}, {}

        def visit(pa, shift, prefix):
            require(pa not in tables and len(tables) < 16, "duplicate or excessive table")
            tables[pa] = dict(shift=shift, va=prefix)
            for index, entry in enumerate(self.words(pa, 1024 if shift == 30 else 512)):
                if not entry:
                    continue
                va = prefix | index << shift
                target = ram(entry & PA_MASK, PAGE)
                if shift > 12:
                    require(entry & ~PA_MASK == 3, "unsupported table or block")
                    visit(target, shift - 9, va)
                else:
                    require(entry & ~(PA_MASK | (3 << 6) | (1 << 54)) == (1 << 58 | 0x43f),
                            "unsupported page descriptor")
                    rights = flags(entry, [(6, "read"), (7, "write")])
                    if not entry & (1 << 54):
                        rights.append("execute")
                    pages[va] = dict(pa=target, rights=rights, cached=True)
        visit(root, 30, 0)
        return dict(tables=tables, pages=pages)

    def threads(self, task, monitor):
        # ksIdleThread, ksDebugTCBs, ksCurSC are consecutive in the pinned kernel.
        idle, head, sc = self.words(IDLE, 3)
        require(self.words(CURRENT)[0] == task, "task changed")
        roles = {idle: "idle", monitor: "monitor", task: "task"}
        require(len(roles) == 3, "ambiguous thread")
        result = {}
        prev = 0
        while head:
            role = roles.get(head, "initialiser")
            require(role not in result, "duplicate or unexpected TCB")
            tcb = pointer(head, 2048)
            require(tcb % PAGE == 2048, "invalid TCB alignment")
            base = tcb - 2048
            nxt, back = self.words(base + 160, 2)
            require(prev == back, "broken debug thread list")
            slots = self.slots(base, 5)
            # Debug kernel DWARF: tcbFault at +0x420, tcbLookupFailure at +0x430.
            (vcpu, state, reply, _, tcb_flags, bound, fault, detail, lookup, guard,
             domain, mcp, priority, sched, yielding, ipc) = self.words(tcb + 0x3f0, 16)
            require(not any((fault, detail, lookup, guard)), f"{role} fault or lookup state")
            require(not vcpu and not yielding and sched, "unexpected TCB attachment")
            period, _, core, owner, donated, ntfn, badge, source = self.words(pointer(sched, 128), 8)
            require(owner == head and not (donated or ntfn or source or core), "SC binding")
            refill = self.words(pointer(sched, 128) + 64, 8) if role in ("monitor", "task") else None
            if refill:
                require(refill[:4] == (2, 0, 1, 0), "unexpected refill layout")
            if role == "task":
                require(sc == sched, "wrong current SC")
            require(state & 15 == {"initialiser": 0, "task": 1, "monitor": 3, "idle": 7}[role],
                    f"unexpected thread state for {role}")
            require(reply & 31 == 0, "unexpected queue or grant flags")
            sp, pc = self.words(tcb + 248, 2)
            result[role] = dict(pa=tcb, slots=slots, sp=sp, pc=pc, state=state & 15,
                                blocked_on=pointer(state & ~15, 16) if state >> 4 else 0,
                                fault=(fault, detail), lookup_failure=(lookup, guard),
                                reply=pointer(reply >> 1, 32) if reply else 0,
                                notification=pointer(bound, 64) if bound else 0, ipc_buffer=ipc,
                                priority=priority, max_priority=mcp, domain=domain, affinity=core,
                                sc=pointer(sched, 128), sc_badge=badge, sc_period_ticks=period,
                                budget_ticks=refill[5] + refill[7] if refill else None,
                                fpu_disabled=bool(tcb_flags & 1))
            prev, head = head, nxt
        require(set(result) == {"task", "monitor", "idle", "initialiser"}, "missing TCB")
        require(not result["idle"]["slots"], "idle thread authority")
        return result

    def inventory(self, task, monitor):
        threads = self.threads(task, monitor)
        nodes, spaces = {}, {}
        pending = []
        for role in ("task", "monitor", "initialiser"):
            slots = threads[role]["slots"]
            require(set(slots) == ({0, 1, 2, 3} if role == "task" else {0, 1, 2})
                    and [slots[i]["type"] for i in range(3)] == ["cnode", "vspace", "frame"],
                    f"{role} internal slots")
            pending.append(slots[0])
            spaces[role] = self.space(slots[1]["pa"])
            if role != "initialiser":
                for page in spaces[role]["pages"].values():
                    page["sha256"] = sha256(self.fetch(page["pa"], PAGE)).hexdigest()
        while pending:
            cap = pending.pop()
            pa = cap["pa"]
            if pa in nodes:
                require(nodes[pa]["radix"] == cap["radix"], "inconsistent CNode")
                continue
            require(len(nodes) < 8, "too many CNodes")
            slots = self.slots(pa, 1 << cap["radix"])
            nodes[pa] = dict(radix=cap["radix"], slots=slots)
            pending.extend(c for c in slots.values() if c["type"] == "cnode")
        require(not self.slots(IRQ_NODE, 256), "unexpected IRQ capability")
        for pos, links in self.links.items():
            for key, reverse in (("prev", "next"), ("next", "prev")):
                ref = links[key]
                require(not ref or self.links.get(ref, {}).get(reverse) == pos, "broken MDB link")
        setup = nodes[threads["initialiser"]["slots"][0]["pa"]]["slots"]
        require(setup[9]["type"] == "frame", "missing boot info")
        info = self.words(setup[9]["pa"], 512)
        require(info[5:7] == (167, 131072) and info[9:11] == (19, 111)
                and info[21:23] == (111, 167), "unexpected BootInfo ranges")
        for i in range(111, 167):
            pos = 23 + (i - 111) * 2
            cap = setup[i]
            require(cap["type"] == "untyped" and info[pos] == cap["pa"]
                    and info[pos+1] == cap["size_bits"] + (cap["device"] << 8), "untyped drift")
        pools = self.words(ASIDS, 128)
        require(pools[0] and not any(pools[1:]), "ASID pool count")
        pool = pointer(pools[0], PAGE)
        require(setup[6]["type"] == "asid_pool" and pool == setup[6]["pa"], "ASID pool")
        active = {i: pointer(v & MASK48 & ~4095, 8192) for i, v in enumerate(self.words(pool, 512))
                  if v & 1}
        require(len(active) == 3 and all(active.get(t["slots"][1]["asid"]) == t["slots"][1]["pa"]
                for role, t in threads.items() if role != "idle"), "ASID binding")
        objects = {}
        for cap in setup.values():
            kind = cap["type"]
            if kind in ("reply", "endpoint", "notification"):
                objects[cap["pa"]] = self.words(cap["pa"], {"reply": 3, "endpoint": 2,
                                                          "notification": 5}[kind])
        return dict(threads=threads, cnodes=nodes, spaces=spaces, links=self.links, objects=objects,
                    asids=active, first_free=info[5], first_frame=info[9])
