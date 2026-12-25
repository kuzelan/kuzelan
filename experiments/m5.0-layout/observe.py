"""Observe the restricted M5 image at setup release and four user entries.

This reads kernel memory through QEMU's debugger. It does not prove arbitrary
startup interleavings or partial failure safety, and does not execute reads.
"""

from hashlib import sha256
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import time

from policy import Mismatch, require

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments/m3-permissions"))
from installed import Walker, pointer  # noqa: E402  pinned release-kernel decoder
from observer import Remote, core_registers  # noqa: E402

CURRENT = 0x60027148  # ksCurThread in restricted ELF 7b06101b
START_THREADS = 0x220d88  # symbol in pinned SDK initialiser ELF ec68f4d6
ENTRY = 0x200000
PPTR_BASE = 1 << 39


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def breakpoint(remote, pc):
    bp = f"1,{pc:x},4"
    remote.ok("Z" + bp)
    remote.stop("c")
    remote.ok("z" + bp)
    regs = core_registers(remote)
    require(regs[32] == pc and regs[33] & 31 == 0, f"wrong stop at {pc:#x}")
    return regs


def current(remote):
    remote.ok("Qqemu.PhyMemMode:1")
    value = int.from_bytes(remote.read(CURRENT, 8), "little")
    remote.ok("Qqemu.PhyMemMode:0")
    return pointer(value, 1024)


def entry_bytes(elf):
    data = Path(elf).read_bytes()
    require(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<Q", data, 24)[0] == ENTRY,
            "unexpected user ELF entry")
    table, = struct.unpack_from("<Q", data, 32)
    stride, count = struct.unpack_from("<HH", data, 54)
    require(stride == 56 and count <= 32, "unexpected user ELF segments")
    for i in range(count):
        kind, flags, offset, va, _, size, _, _ = struct.unpack_from("<II6Q", data, table + i * stride)
        if kind == 1 and flags & 1 and va == ENTRY and size >= 64:
            require(offset + size <= len(data), "short user text")
            return data[offset:offset + 64]
    raise ValueError("missing user entry text")


def entry_authority(remote, snapshot, role):
    """Re-read this role's CSpace and VSpace after a processor switch."""
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        walker = Walker(remote.read)
        walker.tcb_offset = 1024
        child = snapshot["children"][role]
        internal = walker.slots(child["tcb"] - 1024, 5)
        require(internal[0] == child["root"] and internal[1] == child["vspace"]
                and internal[2]["pa"] == child["ipc_frame"]
                and internal.get(3) == child["fault_cap"],
                f"{role}: TCB root or IPC binding changed at entry")
        root = child["root"]
        root_caps = walker.slots(root["pa"], 1 << root["radix"])
        if role == "monitor":
            leaf = root_caps
        else:
            require(set(root_caps) == {0} and root_caps[0] == child["leaf_root"],
                    f"{role}: root changed at entry")
            cap = root_caps[0]
            leaf = walker.slots(cap["pa"], 1 << cap["radix"])
        require(leaf == child["leaf"], f"{role}: installed CSpace changed at entry")
        require(walker.space(child["vspace"]["pa"])["pages"] == child["space"],
                f"{role}: installed mappings changed at entry")
        fields = walker.words(child["tcb"] + 0x338, 18)
        require(fields[4] == int(child["fpu_disabled"])
                and fields[11:13] == (child["priority"], child["priority"])
                and pointer(fields[13], 128) == child["sched_context"]
                and (pointer(fields[5], 64) if fields[5] else 0)
                == child["bound_notification"],
                f"{role}: processor or priority flags changed at entry")
        return True
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def installed(remote, expected_states=None, priorities=None):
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
        endpoint = service["leaf"][1]
        require(set(service["leaf"]) == {1, 3, 4}
                and endpoint["type"] == "endpoint" and endpoint["rights"] == ["receive"]
                and endpoint["badge"] == 0, "wrong service receive authority")
        for role, child, badge in (("A", a, 3), ("B", b, 4)):
            leaf = child["leaf"]
            require(set(leaf) == {1, 3, 4, 75}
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


def check_layout(children):
    """Compare every child mapping independently of capDL. Setup is separately trusted."""
    frames, replies, roots = set(), set(), set()
    monitor = children["monitor"]["leaf"]
    require(monitor[1]["type"] == "endpoint" and monitor[1]["badge"] == 0
            and monitor[1]["rights"] == ["receive"], "monitor: excess fault authority")
    for i, role in enumerate(("A", "B", "service"), 10):
        require(monitor[i] == dict(type="tcb", pa=children[role]["tcb"]),
                f"monitor: wrong TCB binding for {role}")
    for role, child in children.items():
        trusted = role == "monitor"
        reply = child["leaf"][2 if trusted else 4]
        require(reply["type"] == "reply" and not reply["rights"]
                and reply["pa"] not in replies, f"{role}: unexpected or shared reply")
        replies.add(reply["pa"])
        for cap, bits in [(child["root"], 55 if trusted else 0)] + (
                [] if trusted else [(child["leaf_root"], 49)]):
            require(cap["guard"] == 0 and cap["guard_bits"] == bits
                    and cap["pa"] not in roots, f"{role}: CNode guard or alias")
            roots.add(cap["pa"])
        text = (0x200000, 0x201000, 0x202000) if trusted else (0x200000,)
        writable = [0xffffffd000, 0xfffffff000]
        writable += [0x203000, 0x204000, 0x205000] if trusted else [0x201000, 0xffffffc000]
        if role == "service":
            writable.append(0x40000000)
        expected = {va: ["read", "execute"] for va in text}
        expected.update({va: ["read", "write"] for va in writable})
        require({va: page["rights"] for va, page in child["space"].items()} == expected,
                f"{role}: wrong installed virtual addresses or permissions")
        for page in child["space"].values():
            require(page["pa"] not in frames, f"{role}: aliased child frame")
            frames.add(page["pa"])


def qemu_command(qemu_sha):
    qemu = Path(shutil.which("qemu-system-aarch64") or "")
    require(qemu.is_file() and sha(qemu) == qemu_sha, "changed QEMU executable")
    return [str(qemu), "-machine", "virt-8.2,virtualization=on,gic-version=2",
               "-cpu", "cortex-a53", "-accel", "tcg", "-smp", "1", "-m", "2G",
               "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "null",
               "-nic", "none", "-no-reboot", "-device",
               "loader,file=loader.img,addr=0x70000000,cpu-num=0", "-S",
               "-chardev", "stdio,id=dbg,signal=off", "-gdb", "chardev:dbg"]


def capture(directory, qemu_sha, priorities=None, role_images=None):
    command = qemu_command(qemu_sha)
    if role_images is None:
        role_images = {"A": "task.elf", "B": "task.elf",
                       "service": "task.elf", "monitor": "monitor.elf"}
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 30
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            snapshot = installed(remote, priorities=priorities)
            fingerprints = {role: entry_bytes(directory / role_images[role])
                            for role in snapshot["children"]}
            entries = []
            for _ in range(4):
                regs = breakpoint(remote, ENTRY)
                tcb = current(remote)
                matches = [role for role, child in snapshot["children"].items()
                           if child["tcb"] == tcb]
                require(len(matches) == 1, "entry TCB absent from installed snapshot")
                role = matches[0]
                require(remote.read(ENTRY, 64) == fingerprints[role],
                        f"{role}: entry bytes differ from linked ELF")
                entry_authority(remote, snapshot, role)
                entries.append(dict(role=role, tcb=tcb, pc=regs[32],
                                    sp=regs[31], pstate=regs[33],
                                    authority_unchanged=True))
                remote.stop("s")
            require({entry["role"] for entry in entries} == set(snapshot["children"]),
                    "not all roles reached one entry")
            remote.ok("Qqemu.PhyMemMode:1")
            walker = Walker(remote.read)
            status = walker.words(snapshot["initialiser"] + 0x338, 2)[1] & 15
            remote.ok("Qqemu.PhyMemMode:0")
            require(status == 0, "initialiser not suspended after entries")
            return dict(command=command, start_threads=START_THREADS, installed=snapshot,
                        entries=entries, initialiser_state_after_entries=status)
        finally:
            vm.kill()


def inject_resume_failure(directory, qemu_sha, ordinal, baseline, priorities=None):
    """Replace one resume CPtr with zero immediately before its kernel call."""
    command = qemu_command(qemu_sha)
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 30
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            require(installed(remote, priorities=priorities) == baseline,
                    "different pre-failure installed state")
            order = ("A", "B", "monitor", "service")
            seen = []
            for i in range(ordinal + 1):
                regs = breakpoint(remote, 0x2290f0)  # seL4_TCB_Resume svc
                role = order[i]
                require(regs[0] == baseline["children"][role]["original_slot"]
                        and regs[1] == 0xd000 and regs[7] == 2**64 - 1,
                        "unexpected compiled resume invocation")
                seen.append(dict(role=role, cptr=regs[0]))
                if i < ordinal:
                    after = breakpoint(remote, 0x2290f4)
                    require(after[1] == 0,
                            "earlier resume did not succeed")
                    remote.stop("s")
            remote.ok("P0=" + struct.pack("<Q", 0).hex())
            require(core_registers(remote)[0] == 0, "fault injection did not set CPtr")
            result = breakpoint(remote, 0x2201e0)  # return from start_threads
            require(result[0] == 2, "invalid CPtr did not propagate kernel error")
            states = {role: ((2, 3) if role == "monitor" else 2) if i < ordinal else 0
                      for i, role in enumerate(order)}
            after = installed(remote, states, priorities)
            for role in order:
                before_child = baseline["children"][role].copy()
                after_child = after["children"][role].copy()
                before_child.pop("state")
                after_child.pop("state")
                require(before_child == after_child,
                        f"{role}: partial failure changed installed authority")
            return dict(ordinal=ordinal, resume_calls=seen,
                        injected_cptr=0, kernel_error=result[0], states=states,
                        installed_authority_unchanged=True)
        finally:
            vm.kill()


def observe(directory, pins, sources):
    directory = Path(directory)
    record = json.loads((directory / "record.json").read_text())
    require(record["sources"] == sources(), "observer or build sources changed")
    expected = {"loader.img": pins["restricted_loader"],
                "capdl.json": pins["capdl"], "initialiser.elf": pins["initialiser"],
                "task.elf": pins["task"], "kernel.elf": pins["restricted_kernel"],
                "monitor.elf": pins["monitor"]}
    require(all(sha(directory / name) == digest for name, digest in expected.items()),
            "changed restricted observation artifact")
    require(record["clean"]["loader"] == pins["restricted_loader"]
            and record["clean"]["capdl"] == pins["capdl"]
            and record["source_kernel"] == pins["restricted_kernel"]
            and record["initialiser"] == pins["initialiser"]
            and record["monitor"] == pins["monitor"],
            "record does not identify restricted image")
    result = capture(directory, record["qemu_sha256"])
    controls = {}
    for name, marker in (("notify", "unintended installed CSpace authority"),
                         ("mapped", "forbidden installed store frame alias")):
        control = directory / name
        require(sha(control / "loader.img") == record["controls"][name + "_loader"]
                and sha(control / "capdl.json") == record["controls"][name + "_capdl"]
                and sha(control / "monitor.elf") == pins["monitor"]
                and sha(control / "task.elf") == pins["task"],
                f"{name}: changed control image")
        try:
            capture(control, record["qemu_sha256"])
        except Mismatch as exc:
            require(marker in str(exc), f"{name}: wrong installed rejection: {exc}")
            controls[name] = str(exc)
        else:
            raise Mismatch(f"{name}: installed control accepted")
    restored = directory / "restored"
    require(sha(restored / "loader.img") == pins["restricted_loader"]
            and sha(restored / "capdl.json") == pins["capdl"]
            and sha(restored / "monitor.elf") == pins["monitor"]
            and sha(restored / "task.elf") == pins["task"],
            "changed restored image")
    repeat = capture(restored, record["qemu_sha256"])
    require(repeat["installed"] == result["installed"]
            and {entry["role"] for entry in repeat["entries"]}
            == {entry["role"] for entry in result["entries"]},
            "restored installed state differs")
    result["controls"] = controls
    result["resume_failures"] = [inject_resume_failure(directory, record["qemu_sha256"], i,
                                                        result["installed"])
                                 for i in range(4)]
    result["restored"] = dict(entries=repeat["entries"],
                              initialiser_state_after_entries=repeat["initialiser_state_after_entries"])
    require(record["sources"] == sources()
            and all(sha(directory / name) == digest for name, digest in expected.items()),
            "source or image changed during observation")
    (directory / "observe.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Installed roles", sorted(result["installed"]["children"]),
          "entries", [entry["role"] for entry in result["entries"]])
    print("Installed controls", controls)
    print("Resume failure states", [item["states"] for item in result["resume_failures"]])
    print("PASS M5.0 observed setup, resume failures and restoration; reads UNOBSERVED")
