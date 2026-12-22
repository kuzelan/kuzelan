"""Read the same TCB across self-Configure, including the detached boot objects."""

from hashlib import sha256
import socket
import struct
import subprocess

from observer import Remote, kernel_stop, stop_at
from probe import PAGE, PPTR_BASE, require
from reconcile import aliases
import guest_abi as release
import proof_driver
from release_walk import ASIDS, HW_ASIDS, IDLE_PTR, Walker
import single_policy
import cpu_profile


def expected_caps(boot):
    slots = release.original(boot).copy()
    base = slots[51]["pa"]
    slots[51] = dict(slots[51], free_index=0x9840 // 16)
    slots[256] = dict(type="vspace", pa=base, asid=2)
    for i, va in enumerate((0, 0x400000, 0xffc0000000, 0xffffe00000)):
        slots[257+i] = dict(type="page_table", pa=base+0x2000+i*PAGE, asid=2, va=va)
    for i, va in enumerate((0xffffffc000, 0xffffffd000, release.IPC)):
        slots[261+i] = dict(type="frame", pa=base+0x6000+i*PAGE, asid=2, va=va,
                            rights=release.ACCESS["rw"])
    slots[22] = dict(slots[22], asid=2, va=0x400000)
    slots[23] = dict(slots[23], asid=2, va=0x401000)
    slots[264] = dict(type="cnode", pa=base+0x9000, radix=6, guard=0, guard_bits=0)
    slots[265] = dict(type="notification", pa=base+0x9800, badge=0, rights=["receive", "send"])
    return slots


def inventory(walker, boot, name):
    before, waiting = name == "before", name == "wait"
    root = boot["boot_root"]
    slots = walker.slots(root, 1 << 17)
    require(slots == expected_caps(boot), "boot slots or allocation drift")
    require(walker._boot_info(slots, boot["threads"]["initialiser"]) == boot["boot_info"],
            "BootInfo changed")
    address = slots[1]["pa"] + PPTR_BASE
    user = walker._thread("user", address, 6 if waiting else 1)
    idle = walker._thread("idle", IDLE_PTR, 7)
    node = slots[264]["pa"]
    nodes = {root: dict(radix=17, slots=slots), node: dict(radix=6, slots=walker.slots(node, 64))}
    spaces = {}
    for role, number in (("initialiser", 3), ("task", 256)):
        space = spaces[role] = walker.space(slots[number]["pa"])
        for page in space["pages"].values():
            page["sha256"] = sha256(walker.fetch(page["pa"], PAGE)).hexdigest()
    walker._kernel(IDLE_PTR if waiting else address, idle if waiting else user)
    # Before first use the new ASID may have no hardware VMID.
    pool = slots[6]["pa"]
    require(walker.words(ASIDS, 128) == (PPTR_BASE + pool,) + (0,)*127, "unexpected ASID pool")
    asids = {i: v for i, v in enumerate(walker.words(pool, 512)) if v}
    vmids = {i: v for i, v in enumerate(walker.words(HW_ASIDS, 256)) if v}
    if not before:
        # Both VSpaces now have VMIDs. Supply the detached root explicitly
        # for Walker's reverse-map check. No second user TCB exists.
        walker._asids(slots, dict(user=user, detached={"slots": {1: slots[3]}}))
    return dict(boot_root=root, cnodes=nodes, spaces=spaces, user=user, idle=idle,
                notification=walker.words(slots[265]["pa"], 5), asids=asids, vmids=vmids,
                slot_words=walker.words(node + 32, 2),
                tls=walker.words(user["pa"] + 35*8, 2), links=walker.links)


def sample(remote, live, name, regs):
    if name != "wait":
        text = b"".join(remote.read(0x400000 + i, 512) for i in range(0, PAGE, 512))
    remote.ok("Qqemu.PhyMemMode:1")
    walker = Walker(remote.read)
    snapshot = walker.boot() if name == "boot" else inventory(walker, live["boot"], name)
    snapshot["dispatcher"] = sha256(walker.fetch(release.layout.DISPATCH_PA, 0xe4)).hexdigest()
    snapshot["regs"] = regs
    snapshot["cpu"] = cpu_profile.read(remote)
    if name != "wait":
        snapshot["text"] = sha256(text).hexdigest()
    live[name] = snapshot
    remote.ok("Qqemu.PhyMemMode:0")


def capture_entry(remote, spec):
    live = dict(trace=[])
    sample(remote, live, "boot", stop_at(remote, 0x400000))
    for i in range(len(spec["calls"])):
        regs = stop_at(remote, 0x4000bc)
        require(regs[6:8] == (0, 2**64 - 1), "expected seL4_Call")
        caps = struct.unpack("<3Q", remote.read(0x405000 + 122*8, 24))
        extra = struct.unpack("<2Q", remote.read(0x405000 + 5*8, 16))
        live["trace"].append(regs[:2] + caps + regs[2:6] + extra)
        if i == len(spec["calls"]) - 1:
            sample(remote, live, "before", regs)
        result = stop_at(remote, 0x4000c0)
        require(result[1] >> 12 == 0, f"setup call {i} failed")
    sample(remote, live, "landing", result)
    sample(remote, live, "entry", stop_at(remote, 0x400200))
    return live


def capture(command, directory, env, spec):
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, env=env,
                                         stdin=guest, stdout=guest) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.stop("?")
            live = capture_entry(remote, spec)
            live["receive"] = stop_at(remote, 0x400370)
            sample(remote, live, "wait", kernel_stop(remote, release.layout.IDLE_PC))
            return live
        finally:
            vm.kill()


def check_spaces(snapshot, caps, policy, spec, waiting):
    spaces = snapshot["spaces"]
    require(set(spaces) == {"initialiser", "task"} and not aliases(snapshot), "alias or extra VSpace")
    setup = {19: (0x400000, "rx"), 20: (0x401000, "r"), 21: (0x402000, "rw"),
             10: (0x405000, "rw"), 9: (0x406000, "rw")}
    for role, vs, tables, mappings in (
            ("initialiser", 3, (16, 17), setup),
            ("task", 256, (257, 258, 259, 260), release.policy_pages(policy, "task"))):
        space = spaces[role]
        tree = {caps[vs]["pa"]: dict(shift=30, va=0)}
        for i, slot in enumerate(tables):
            tree[caps[slot]["pa"]] = dict(shift=12 if i % 2 else 21, va=caps[slot]["va"])
        require(space["tables"] == tree, f"{role} page tables")
        require(set(space["pages"]) == {va for va, _ in mappings.values()}, f"{role} pages")
        for slot, (va, access) in mappings.items():
            page = space["pages"][va]
            require(page["pa"] == caps[slot]["pa"] and caps[slot]["va"] == va
                    and page["rights"] == release.ACCESS[access] and page["cached"],
                    f"{role} mapping at {va:#x}")
            if 19 <= slot <= 23:
                digest = spec["done"] if waiting and slot == 23 else spec["hashes"][slot-19]
                require(page["sha256"] == digest, f"{role} contents at {va:#x}")
            elif role == "task":
                require(page["sha256"] == sha256(bytes(PAGE)).hexdigest(), "nonzero task memory")


def check_translation(snapshot, caps, before):
    # Bit 0 denotes a valid ASID, bit 1 a valid VMID, bits 2..9 identify it.
    expected = {1: PPTR_BASE + caps[3]["pa"] + 7,
                2: PPTR_BASE + caps[256]["pa"] + (1 if before else 11)}
    require(snapshot["asids"] == expected and snapshot["vmids"] == ({1: 1} if before else {1: 1, 2: 2}),
            "ASID or VMID drift")


def notification_rights(words, pa, expected):
    """Cross-check slot 1 with a second read of its two raw capability words."""
    low, badge = words
    target = low & ((1 << 57) - 1)
    require(low >> 59 == 6 and target == PPTR_BASE + pa and badge == expected["badge"],
            "wrong notification identity or badge")
    return [r for bit, r in ((58, "receive"), (57, "send")) if low & (1 << bit)]


def check_stop(snapshot, name, caps, policy, spec):
    before, waiting = name == "before", name == "wait"
    require(snapshot["dispatcher"] == release.DISPATCH, "unexpected syscall dispatcher")
    require(snapshot["boot_root"] == caps[2]["pa"] and release.original(snapshot) == caps,
            "original authority drift")
    check_translation(snapshot, caps, before)
    check_spaces(snapshot, caps, policy, spec, waiting)
    task = policy["task"]
    recv = task["slots"]["1"]
    user = snapshot["user"]
    cspace, vspace, ipc = (caps[2], 3, 10) if before else (dict(caps[264], guard_bits=58), 256, 263)
    require(user["pa"] == caps[1]["pa"] and user["state"] == (6 if waiting else 1)
            and user["slots"] == {0: cspace, 1: caps[vspace], 2: dict(caps[ipc], asid=0)}
            and user["ipc_buffer"] == caps[ipc]["va"] and not user["notification"],
            "wrong TCB, roots or IPC buffer")
    # Before Configure the destination is prepared but not active. Afterwards
    # follow the measured TCB root. The boot table itself always retains send.
    task_node = caps[264]["pa"] if before else user["slots"][0]["pa"]
    rights = notification_rights(snapshot["slot_words"], caps[265]["pa"], recv)
    require(set(snapshot["cnodes"]) == {caps[2]["pa"], task_node}
            and snapshot["cnodes"][task_node] == dict(radix=6, slots={
                1: dict(caps[265], rights=rights, badge=recv["badge"])}), "task authority")
    require(user["sc"] == caps[14]["pa"] and user["sc_period_ticks"] == 0
            and user["priority"] == task["priority"] and user["max_priority"] == task["maximum_priority"]
            and user["budget_ticks"] == task["budget_us"] * 62500 // 1000
            and user["sc_badge"] == user["domain"] == user["affinity"] == 0, "scheduling changed")
    address = PPTR_BASE + user["pa"]
    queue = (address << 16 | 1, address, 0, 0, 0) if waiting else (0,) * 5
    require(snapshot["notification"] == queue and user["blocked_on"] == (caps[265]["pa"] if waiting else 0),
            "unexpected notification queue")
    regs = snapshot["regs"]
    if waiting:
        require(user["pc"] == 0x400374 and regs[32] == release.layout.IDLE_PC, "wrong wait site")
        # AArch64 registerset.h indices 35,36. Read saved TLS only after switch to idle.
        require(snapshot["tls"] == (0, 0), "saved TLS")
    else:
        require(snapshot["text"] == spec["hashes"][0 if before else 3], "wrong live code page")
        if name == "entry":
            check_entry(regs)
        else:
            require(regs[32] == (0x4000bc if before else 0x4000c0)
                    and (before or regs[:2] == (0, 0)), "self-Configure boundary")
    return rights


def check_entry(regs):
    require(regs[:33] == (0,)*31 + (release.IPC - PAGE, 0x400200)
            and not regs[33] & 0xf000001f, "unclean task entry")


def inspect_entry(live, spec):
    """M3.5 stops before the disposable task runs. No wait or behaviour credit."""
    return _inspect(live, spec, through_wait=False)


def inspect(live, spec):
    """The original v3 task always requires direct receive and the idle stop."""
    return _inspect(live, spec, through_wait=True)


def _inspect(live, spec, *, through_wait, stock=False):
    try:
        policy = single_policy.contract()
        trace = live["trace"]
        require(len(trace) == len(spec["calls"]), "missing setup call")
        raw = struct.pack("<Q", len(trace)) + b"".join(struct.pack("<11Q", *row) for row in trace)
        require(release.decode_calls(raw.ljust(PAGE, b"\0"), expected=len(trace)) == spec["calls"],
                "setup invocation drift")
        boot = live["boot"]
        # Require the same boot projection even for guests that earn no proof.
        release.check_boot(boot, spec)
        proof_driver.bind_boot(boot)
        require(boot["text"] == spec["hashes"][0], "wrong boot code")
        regs = boot["regs"]
        require(regs[0] == 0x406000 and regs[32] == release.ROOT and regs[33] & 31 == 0,
                "boot PC, mode or BootInfo")
        cpu_profile.check(live, through_wait=through_wait, stock=stock)
        caps = expected_caps(boot)
        root = boot["threads"]["initialiser"]
        # Bind the model's boot values even though no delay bound enters the proof.
        require(root["budget_ticks"] == 312500 and root["sc_badge"] == 0, "boot scheduling profile")
        require(boot["current"] == root["pa"] == caps[1]["pa"]
                and root["slots"] == {0: caps[2], 1: caps[3], 2: dict(caps[10], asid=0)}
                and root["ipc_buffer"] == caps[10]["va"]
                and root["notification"] == root["reply"] == root["blocked_on"] == 0, "boot TCB authority")
        names = ("before", "landing", "entry") + (("wait",) if through_wait else ())
        samples = {name: check_stop(live[name], name, caps, policy, spec) for name in names}
        installed = samples["entry"]
        require(all(rights == installed for rights in samples.values()), "inconsistent task rights")
        if through_wait:
            regs = live["receive"]
            require(regs[32] == 0x400370 and regs[0] == 1 and regs[7] == 2**64 - 7,
                    "expected direct receive on slot 1")
        expected = policy["task"]["slots"]["1"]["rights"]
        return dict(verdict="PASS" if installed == expected and not stock else "REJECT",
                    platform="EXCESS" if stock else "restricted",
                    holder="task", tcb=root["pa"], cnode=caps[264]["pa"], slot=1,
                    object="notification", notification=caps[265]["pa"], badge=caps[265]["badge"],
                    expected=expected, installed=installed, samples=samples,
                    added=sorted(set(installed) - set(expected)),
                    removed=sorted(set(expected) - set(installed)))
    except (IndexError, KeyError, TypeError, struct.error) as exc:
        raise ValueError("incomplete handover evidence") from exc


def verify(live, spec):
    single_policy.check_calls(single_policy.contract(), spec["calls"])
    result = inspect(live, spec)
    require(result["verdict"] == "PASS", "task authority")
    return result
