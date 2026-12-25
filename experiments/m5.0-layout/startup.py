"""Check M5.1 startup, including one fresh initialiser failure per invocation."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from observe import (ENTRY, PPTR_BASE, ROOT, START_THREADS, Remote, Walker, breakpoint,
                     core_registers, current, entry_authority, installed,
                     qemu_command, sha)
from observer import kernel_stop
from policy import require
from startup_model import (ROLES, SETUP, SLOTS, TOTAL, check_authority,
                           check_history, check_retry_history, explore)
from startup_effects import RETRY_CALLS, TCB_CALLS, check_kernel_source, ledger

HERE = Path(__file__).resolve().parent
INIT_ENTRY = 0x222c38
ABORT = 0x222d20
HANDLE_FAULT = 0xffc001bc00
ACTIVATE = 0xffc0017cd4
POST_SUSPEND = 0xffc00189c4  # pinned suspend(): after inactive state store
SUSPEND_STORE = bytes.fromhex("8ba101f9")  # str x11, [x12, #0x340]
IPC = 0x261000
PRIORITIES = {"A": 2, "B": 1, "service": 3}
ALIAS_START = 0x253000
ALIAS_END = 0x25f000
ALIAS_LOAD = 0x21c7d8  # pinned initialiser: ldr x8, [x0]


@contextmanager
def physical(remote):
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        walker = Walker(remote.read)
        walker.tcb_offset = 1024
        yield walker
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def sites(elf):
    """All aligned SVC instructions in executable PT_LOAD segments."""
    data = elf.read_bytes()
    table, = struct.unpack_from("<Q", data, 32)
    stride, count = struct.unpack_from("<HH", data, 54)
    found = []
    for i in range(count):
        kind, flags, offset, va, _, size, _, _ = struct.unpack_from(
            "<II6Q", data, table + i * stride)
        if kind == 1 and flags & 1:
            for pos in range(0, size - 3, 4):
                word, = struct.unpack_from("<I", data, offset + pos)
                if word & 0xffe0001f == 0xd4000001:
                    found.append(va + pos)
    require(len(found) == 25, "unexpected SVC sites in pinned initialiser")
    return found


def invocation(remote, regs, pcs):
    pc, slot, tag = regs[32], regs[0], regs[1]
    require(pc in pcs and regs[33] & 31 == 0 and regs[7] == 2**64 - 1
            and remote.read(pc, 4) == bytes.fromhex("010000d4"),
            "unexpected compiled call or early child entry")
    length, extra = tag & 127, (tag >> 7) & 3
    require(length <= 120, "oversize setup call")
    words = list(regs[2:2 + min(length, 4)])
    if length > 4:
        words.extend(struct.unpack(f"<{length - 4}Q",
                                   remote.read(IPC + 40, (length - 4) * 8)))
    caps = list(struct.unpack(f"<{extra}Q", remote.read(IPC + 122 * 8, extra * 8))) if extra else []
    return [pc, slot, tag, words, caps]


def thread_states(remote, initialiser, root, completed):
    """Look only at TCB slots during construction. Other objects are partial."""
    with physical(remote) as w:
        states = {"initialiser": w.words(initialiser + 0x340)[0] & 15}
        tcbs = w.slots(root + SLOTS[0] * 32, 4)
        for i, role in enumerate(ROLES):
            # Retypes 42..45 in the checked zero-based trace create these slots.
            require((i in tcbs) == (completed > 42 + i), "wrong TCB population")
            if i in tcbs:
                require(tcbs[i]["type"] == "tcb", "wrong child object")
                state = w.words(tcbs[i]["pa"] + 0x340)[0] & 15
                allowed = (2, 3) if role == "monitor" else (2,)
                if completed <= SETUP + i:
                    allowed = (0,)
                require(state in allowed, "unexpected child activity at setup cut")
                states[role] = state
        return states


def validate_pre_tcb(index, call, cap, state, slots):
    """Reject an unexpected target, old cap slot or runnable TCB."""
    cptr, label, occupied = TCB_CALLS[index]
    require(call[1] == cptr and call[2] >> 12 == label, "wrong pre-TCB invocation")
    require(cap is not None and cap["type"] == "tcb", "wrong pre-TCB target cap")
    kinds = {0: "cnode", 1: "vspace", 2: "frame", 3: "endpoint"}
    require(state == 0 and set(slots) == set(occupied)
            and all(slots[i]["type"] == kinds[i] for i in occupied),
            f"pre-TCB old slots or target activity changed at {index}: "
            f"state={state}, slots={[(i, cap['type']) for i, cap in slots.items()]}")
    return dict(index=index, cptr=cptr, tcb=cap["pa"], state=state,
                old_slots={str(i): slots[i] for i in occupied})


def pre_tcb_state(remote, initialiser, root, index, call):
    """Read the target's old internal caps before a pinned TCB invocation."""
    require(current(remote) == initialiser, "wrong pre-TCB invocation")
    with physical(remote) as w:
        cap = w.slots(root + call[1] * 32, 1).get(0)
        require(cap is not None and cap["type"] == "tcb", "wrong pre-TCB target cap")
        tcb = cap["pa"]
        state = w.words(tcb + 0x340)[0] & 15
        slots = w.slots(tcb - 1024, 5)
    return validate_pre_tcb(index, call, cap, state, slots)


def inventory(remote, roots):
    with physical(remote) as w:
        caps = w.slots(roots[0]["pa"], 1 << 17)
        pages = w.space(roots[1]["pa"])["pages"]
        return dict(slots=caps, pages=pages)


def alias_trap(trap, regs, address):
    # QEMU reports the base of a ranged watch, not the individual access.
    # The pinned load instruction uses X0 as its exact effective address.
    require(trap.startswith(b"T05") and b"awatch:253000;" in trap
            and regs[32] == ALIAS_LOAD and regs[0] == address and regs[33] & 31 == 0,
            f"alias watch control failed at {address:#x}: {trap!r}, pc={regs[32]:#x}")


def retired_self_suspend(regs, initialiser, active_tcb, state, store):
    """Confirm the pinned self-suspend reached its inactive-state store."""
    require(regs[32] == POST_SUSPEND and regs[33] & 31 in (8, 9),
            "self-suspend post-store stop missing")
    require(store == SUSPEND_STORE, "self-suspend kernel state store changed")
    require(active_tcb == initialiser and regs[12] == PPTR_BASE + initialiser,
            "self-suspend targeted another thread")
    require(state == 0, "initialiser not inactive after self-suspend")
    return dict(pc=regs[32], target=initialiser, state=state, store=store.hex())


def watch_payload(remote):
    # A positive watch on the initialiser's stack precedes the real watch.
    remote.ok("Z4,24e000,1000")
    trap = remote.packet("c")
    remote.ok("z4,24e000,1000")
    require(trap.startswith(b"T05") and b"awatch:24e000;" in trap
            and core_registers(remote)[32] == 0x220d8c, "stack watch control failed")
    # Execute a read-only instruction from the pinned ELF in this disposable
    # boot. Both addresses use the exact range watched during handover.
    require(remote.read(ALIAS_LOAD, 4) == bytes.fromhex("080040f9"),
            "changed alias control instruction")
    saved = core_registers(remote)
    controls = []
    remote.ok("Z4,253000,c000")
    for address in (ALIAS_START, ALIAS_END - 8):
        remote.ok("P0=" + struct.pack("<Q", address).hex())
        remote.ok("P20=" + struct.pack("<Q", ALIAS_LOAD).hex())
        hit = remote.packet("c")
        observed = core_registers(remote)
        alias_trap(hit, observed, address)
        remote.ok("z4,253000,c000")
        remote.stop("s")
        completed = core_registers(remote)
        require(completed[32] == ALIAS_LOAD + 4
                and completed[8] == int.from_bytes(remote.read(address, 8), "little"),
                "alias control read did not complete")
        controls.append(dict(address=observed[0], watch_pc=observed[32],
                             completed_pc=completed[32], trap=hit.decode("ascii")))
        if address != ALIAS_END - 8:
            remote.ok("Z4,253000,c000")
    for register in (0, 8, 32):
        remote.ok(f"P{register:x}=" + struct.pack("<Q", saved[register]).hex())
    require(core_registers(remote) == saved, "alias control did not restore registers")
    # Overlaps all 12 child image frames. Any access now produces an
    # unexpected stop instead of the next SVC, abort or kernel transition.
    remote.ok("Z4,253000,c000")
    return dict(stack_control=trap.decode("ascii"), alias_controls=controls,
                watched=[ALIAS_START, ALIAS_END], restored_pc=saved[32],
                restored_registers=True)


def run_boot(remote, pcs, baseline=None, fault=None):
    remote.stop("?")
    breakpoint(remote, INIT_ENTRY)
    initialiser = current(remote)
    with physical(remote) as w:
        roots = w.slots(initialiser - 1024, 5)
        require(roots[0]["radix"] == 17 and w.words(initialiser + 0x3b0)[0] == IPC,
                "wrong setup roots or IPC buffer")
    root = roots[0]["pa"]
    result = dict(initialiser=initialiser, roots=roots, fault=fault)
    if baseline is None:
        initial = inventory(remote, roots)
        require([n for n, cap in initial["slots"].items() if cap["type"] == "tcb"] == [1]
                and initial["slots"][1]["pa"] == initialiser, "unexpected initial TCBs")
        result["boot"] = initial
    else:
        require(roots == baseline["roots"] and initialiser == baseline["initialiser"],
                "changed initial state")
    for pc in [*pcs, ENTRY, START_THREADS, ABORT]:
        remote.ok(f"Z1,{pc:x},4")
    calls, replies, pre_tcb = [], [], []
    for index in range(TOTAL):
        remote.stop("c")
        regs = core_registers(remote)
        if index == SETUP:
            require(regs[32] == START_THREADS and current(remote) == initialiser,
                    "missed release barrier")
            snapshot = installed(remote, priorities=PRIORITIES)
            if baseline is None:
                result["installed"] = snapshot
                result["retained"] = inventory(remote, roots)
                result["aliases"] = check_authority(snapshot, result["retained"]["pages"])
            else:
                require(snapshot == baseline["installed"], "changed release authority")
            remote.ok(f"z1,{START_THREADS:x},4")
            remote.ok(f"z1,{ENTRY:x},4")  # from here dispatch is permitted
            result["data_watch"] = watch_payload(remote)
            if baseline is not None:
                require(result["data_watch"] == baseline["data_watch"],
                        "changed release watch controls")
            remote.stop("c")
            regs = core_registers(remote)
        call = invocation(remote, regs, pcs)
        pc = call[0]
        if baseline is not None:
            require(call == baseline["calls"][index], "different pre-failure call history")
        calls.append(call)
        if index in TCB_CALLS:
            sample = pre_tcb_state(remote, initialiser, root, index, call)
            if baseline is not None:
                require(sample == baseline["pre_tcb"][len(pre_tcb)],
                        "changed pre-TCB old slots")
            pre_tcb.append(sample)
        remote.ok(f"z1,{pc:x},4")
        if index == fault:
            remote.ok("P0=" + struct.pack("<Q", 0).hex())
            require(core_registers(remote)[0] == 0, "null CPtr injection failed")
        elif index == TOTAL - 1:
            require(call[1:] == [1, 0xc000, [], []], "wrong self-suspend")
            break
        reply = breakpoint(remote, pc + 4)[1]
        remote.ok(f"Z1,{pc:x},4")
        if index == fault:
            require(reply == 0x2001, "expected InvalidCapability from null CPtr")
            result.update(call=call, injected_cptr=0, error_tag=reply)
            remote.stop("c")
            require(core_registers(remote)[32] == ABORT and current(remote) == initialiser
                    and remote.read(ABORT, 4) == bytes.fromhex("200020d4"),
                    "failed invocation did not reach abort trap")
            result["at_abort"] = thread_states(remote, initialiser, root, index)
            remote.ok(f"z1,{ABORT:x},4")
            result["abort_pc"] = ABORT
            result["fault_pc"] = kernel_stop(remote, HANDLE_FAULT)[32]
            require(current(remote) == initialiser, "wrong fault source")
            break
        # TCB_SetFlags returns a single word. All other success tags are empty.
        require(reply == int(call[2] >> 12 == 17), "unexpected setup response tag")
        replies.append(reply)
        remote.stop("s")
    if fault is None:
        # activateThread is a generic kernel entry and can run on an earlier
        # interrupt. First observe the pinned store in suspend(self).
        regs = kernel_stop(remote, POST_SUSPEND)
        active_tcb = current(remote)
        store = remote.read(POST_SUSPEND - 4, 4)
        with physical(remote) as w:
            state = w.words(initialiser + 0x340)[0] & 15
        result["retirement"] = retired_self_suspend(
            regs, initialiser, active_tcb, state, store)
    result["activation_pc"] = kernel_stop(remote, ACTIVATE)[32]
    completed = TOTAL - 1 if fault is None else fault
    result["at_activation"] = thread_states(remote, initialiser, root, completed)
    if result["at_activation"]["initialiser"] != 0:
        raise ValueError(f"initialiser still active at activation: fault={fault}, "
                         f"state={result['at_activation']['initialiser']}, "
                         f"next_tcb={current(remote):#x}")
    result["next_tcb"] = current(remote)
    if completed >= SETUP:
        for role in ROLES:
            entry_authority(remote, snapshot, role)
        result["authority_rechecked"] = True
    result["pre_tcb"] = pre_tcb
    if fault is None:
        result.update(calls=calls, replies=replies, cuts=check_history(calls))
    return result


def boot(command, directory, pcs, baseline=None, fault=None):
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 45
            return run_boot(remote, pcs, baseline, fault)
        finally:
            vm.kill()


def inputs(directory):
    """Resolve the paired M4.0 builds by digest in this worktree only."""
    m50 = runpy.run_path(str(HERE / "run.py"))
    m51 = runpy.run_path(str(HERE.parent / "m5.1-read/run.py"))
    m40 = runpy.run_path(str(HERE.parent / "m4.0-platform/run.py"))
    record = json.loads((directory / "record.json").read_text())
    require(m51["sources"]() == record["sources"], "stale M5.1 source manifest")
    candidates = (ROOT / ".evidence/m40-build").glob("*/manifest.json")
    matched = next((p for p in candidates if sha(p) == record["m40"]["manifest"]), None)
    require(matched and m51["check_m40"](matched.parent, m40) == record["m40"],
            "missing or stale M4.0 record")
    check_kernel_source(json.loads(matched.read_text()))
    pins = m51["PINS"]
    clean = {name: pins[name] for name in ("loader.img", "capdl.json", "A.elf",
                                             "B.elf", "service.elf")}
    clean["system.xml"] = pins["xml"]
    require(record["artifacts"]["clean"] == clean and all(
        sha(directory / "clean" / name) == digest for name, digest in clean.items()),
        "wrong M5.1 clean image")
    for name, key in (("initialiser", "initialiser"), ("monitor", "monitor"),
                      ("kernel", "restricted_kernel")):
        folder = directory if name == "kernel" else directory / "clean"
        require(record[name] == m50["PINS"][key] == sha(folder / (name + ".elf")),
                f"changed {name} ELF")
    sources = dict(record["sources"])
    for name in ("startup.py", "startup_model.py", "startup_test.py", "startup_effects.py"):
        sources[str((HERE / name).relative_to(ROOT))] = sha(HERE / name)
    return dict(sources=sources, m40=record["m40"], record_sha256=sha(directory / "record.json"),
                clean=clean, kernel=record["kernel"], initialiser=record["initialiser"],
                monitor=record["monitor"])


def challenge(calls):
    # Move the first resume immediately before the final service CNode link.
    early = list(calls)
    early[SETUP - 1], early[SETUP] = early[SETUP], early[SETUP - 1]
    try:
        check_history(early)
    except ValueError as exc:
        require(str(exc) == "release before complete setup", "wrong early-release rejection")
        return str(exc)
    raise ValueError("early release accepted")


def campaign(directory, model, output_dir=None):
    identity = inputs(directory)
    manifest_path = next(p for p in (ROOT / ".evidence/m40-build").glob("*/manifest.json")
                         if sha(p) == identity["m40"]["manifest"])
    manifest = json.loads(manifest_path.read_text())
    command = qemu_command(identity["m40"]["qemu"])
    clean = directory / "clean"
    pcs = sites(clean / "initialiser.elf")
    baseline = boot(command, clean, pcs)
    effect_ledger = ledger(baseline["calls"], manifest)
    retries = check_retry_history(baseline["calls"], baseline["cuts"], effect_ledger,
                                  baseline["pre_tcb"], RETRY_CALLS)
    rejected = challenge(baseline["calls"])
    print("Setup trace", SETUP, "calls. Early release rejected.", flush=True)
    trials = []
    for index in range(TOTAL):
        try:
            trials.append(boot(command, clean, pcs, baseline, index))
        except (ValueError, OSError) as exc:
            raise ValueError(f"call {index}: {exc}") from exc
        if (index + 1) % 50 == 0:
            print("Checked failures", index + 1, flush=True)
    restored = boot(command, clean, pcs)
    for key in ("calls", "replies", "boot", "installed", "retained", "aliases", "pre_tcb",
                "data_watch", "retirement"):
        require(baseline[key] == restored[key], f"restoration changed {key}")
    require(identity == inputs(directory) and qemu_command(identity["m40"]["qemu"]) == command,
            "startup inputs changed during campaign")
    result = dict(inputs=identity, model=model, command=command, svc_sites=pcs,
                  effect_ledger=effect_ledger, retry_model=retries,
                  baseline=baseline, early_release=rejected, failures=trials, restored=restored)
    parent = output_dir if output_dir is not None else ROOT / ".evidence/m5-startup"
    parent.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(dir=parent)) / "startup.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print("Evidence", output, sha(output))
    print("PASS M5.1 local startup trace,", TOTAL, "call failures and restoration")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--record", type=Path, help="fresh M5.1 evidence directory")
    parser.add_argument("--output-dir", type=Path, help="private startup evidence destination")
    args = parser.parse_args()
    if (args.action == "all") != bool(args.record):
        parser.error("only all requires --record")
    if args.output_dir and args.action != "all":
        parser.error("only all accepts --output-dir")
    tests = unittest.defaultTestLoader.loadTestsFromName("startup_test")
    require(tests.countTestCases() > 0 and unittest.TextTestRunner().run(tests).wasSuccessful(),
            "failed startup checks")
    model = explore()
    print("PASS M5.1 bounded startup model", model, flush=True)
    if args.action == "all":
        campaign(args.record.resolve(), model,
                 args.output_dir.resolve() if args.output_dir else None)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M5 startup: {exc}")
