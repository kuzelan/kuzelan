"""M3.5. A disposable debug guest can request a kernel halt without a capability."""

from hashlib import sha256
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
from threading import Timer
import time

import embedded
from installed import Walker
from observer import Remote, entry_bytes, kernel_stop, stop_at
from policy import check_regression, reconcile
from probe import ENTRY, PAGE, PPTR_BASE, inspect_task, require

KERNEL = "d5ae059a020d878641904a42e7764954710856945554ecf85ab342c7ba449750"
POLICY = "93d486e952c755008b9abffca1619e27f1e979eb5b128b865dba3127e5bf1de5"
IMAGE = "891e716ed5d596089c14e97611dbead05c94f89310533ba13c60ace7b14dc7f6"
OFFSET = 0x2957c0
TIMEOUT = 15
HALT = -14  # Debug SDK include/sel4/syscall.h, arm_sys_null in sel4_arch/syscalls.h
# movn x7, #13 ; svc #0 ; b . (any return to the task fails the trial)
PROGRAM = struct.pack("<3I", 0x928001a7, 0xd4000001, 0x14000000)
# Pinned debug seL4 ELF. Check each instruction live in the corresponding context.
STOPS = {
    "svc": (ENTRY + 4, 0xd4000001),
    "dispatch": (0xffc0024a40, 0xb100301f),  # handleUnknownSyscall
    "debug_halt": (0xffc0024ec4, 0x900000c0),  # taken branch for -14
    "halt": (0xffc0012630, 0xa9bf7bfd),
    "wait": (0xffc00113b8, 0xd503207f),  # idle_thread, WFI
}


def specimen(original, entry):
    """Only the first three instructions in the embedded task frame may change."""
    spec = embedded.decode(original)
    frame = spec["objects"][spec["mappings"]["task"][str(ENTRY)]["target"]]
    require(original[OFFSET:OFFSET + 64] == entry and
            sha256(original[OFFSET:OFFSET + PAGE]).hexdigest() == frame["sha256"], "debug task frame")
    image = original[:OFFSET] + PROGRAM + original[OFFSET + len(PROGRAM):]
    require(sha256(image).hexdigest() == IMAGE, "wrong debug specimen")
    frame["sha256"] = sha256(image[OFFSET:OFFSET + PAGE]).hexdigest()
    return image, spec


def inspect(remote, monitor, task, contract, spec, header):
    """Stop before the first task instruction. Require the original v1 discrepancies."""
    remote.stop("?")
    bp = f"1,{ENTRY:x},4"
    remote.ok("Z" + bp)
    monitor_entry = remote.at_entry(monitor)
    monitor_ptr = remote.current()
    remote.ok("Qqemu.PhyMemMode:0")
    remote.ok("z" + bp)
    remote.stop("s")
    remote.ok("Z" + bp)
    task_entry = remote.at_entry(task)
    remote.ok("z" + bp)
    task_ptr = remote.current()
    sample = inspect_task(remote.read, task)
    live = Walker(remote.read).inventory(task_ptr, monitor_ptr)
    live["entry"] = dict(task=task_entry, monitor=monitor_entry)
    remote.ok("Qqemu.PhyMemMode:0")
    diff = reconcile(contract, spec, live, header)
    check_regression(diff, spec)
    require(sample["tcb"] == live["threads"]["task"]["pa"], "debug task identity")
    return dict(sample=sample, live=live, comparison=diff)


def observe(remote, task):
    trace = {}
    for name, (pc, _) in STOPS.items():
        regs = (stop_at if name == "svc" else kernel_stop)(remote, pc)
        opcode = int.from_bytes(remote.read(pc, 4), "little")
        tcb = remote.current() - PPTR_BASE
        require(tcb == task, "different debug thread")
        event = dict(pc=regs[32], pstate=regs[33], opcode=opcode, tcb=tcb,
                     x0=regs[0], x7=regs[7], lr=regs[30])
        if name != "svc":
            event["saved_x7"] = int.from_bytes(remote.read(task + 56, 8), "little")
            event["fault_pc"] = int.from_bytes(remote.read(task + 0x110, 8), "little")
        remote.ok("Qqemu.PhyMemMode:0")
        trace[name] = event
    return trace


def verify(trace, task):
    require(list(trace) == list(STOPS), "missing debug observation")
    number = 2**64 + HALT
    for name, (pc, opcode) in STOPS.items():
        event = trace[name]
        require(event["tcb"] == task and event["pc"] == pc and event["opcode"] == opcode,
                "wrong debug stop")
        if name == "svc":
            require(event["pstate"] & 31 == 0 and event["x7"] == number, "wrong debug request")
        else:
            require(event["pstate"] & 31 in (8, 9) and event["saved_x7"] == number
                    and event["fault_pc"] == ENTRY + 4, "wrong debug caller")
    require(trace["dispatch"]["x0"] == trace["debug_halt"]["x0"] == number, "wrong debug dispatch")
    # halt() has multiple callers. The return address must follow this case's BL.
    require(trace["halt"]["lr"] == 0xffc0024ef4, "unrelated halt")
    require(trace["wait"]["lr"] == 0xffc00126fc and trace["wait"]["pstate"] & 0x3c0 == 0x3c0,
            "expected masked wait from halt")


def challenge(trace, task):
    rejected = []
    for reason, altered in (
            ("missing debug observation", {k: v for k, v in trace.items() if k != "debug_halt"}),
            ("unrelated halt", dict(trace, halt=dict(trace["halt"], lr=0xffc0024bb4)))):
        try:
            verify(altered, task)
        except ValueError as exc:
            require(str(exc) == reason, "wrong debug control failure")
            rejected.append(reason)
        else:
            raise ValueError("accepted " + reason)
    return rejected


def run(m2, prepare):
    policy = Path(__file__).with_name("contract.json").read_bytes()
    require(sha256(policy).hexdigest() == POLICY, "debug contract changed")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        sdk, board, tools = prepare(m2, work, "debug", KERNEL)
        m2["build"](sdk, work, "positive")
        loader = work / "loader.img"
        elf = work / "task.elf"
        header = board / "include/kernel/gen_config.h"
        monitor = entry_bytes(board / "elf/monitor.elf")
        image, spec = specimen(loader.read_bytes(), entry_bytes(elf))
        loader.write_bytes(image)
        require(m2["sha"](loader) == IMAGE, "debug image changed")
        client, guest = socket.socketpair()
        with client, guest, subprocess.Popen(tools["command"], cwd=work, env=m2["ENV"],
                                             stdin=guest, stdout=guest) as vm:
            guest.close()
            deadline = time.monotonic() + TIMEOUT
            watchdog = Timer(TIMEOUT, vm.kill)
            try:
                watchdog.start()
                remote = Remote(client)
                initial = inspect(remote, monitor, image[OFFSET:OFFSET + 64],
                                  json.loads(policy), spec, header.read_text())
                task = initial["sample"]["tcb"]
                trace = observe(remote, task)
                require(time.monotonic() < deadline, "debug watchdog expired")
            finally:
                watchdog.cancel()
                vm.kill()
        require(m2["sha"](loader) == IMAGE, "debug image changed during inspection")
        verify(trace, task)
        return dict(**tools, **initial, embedded=spec, contract_sha256=POLICY, loader_sha256=IMAGE,
                    config_sha256=m2["sha"](header), original_loader_sha256=embedded.IMAGE_SHA256,
                    original_task_elf_sha256=m2["sha"](elf), program_hex=PROGRAM.hex(), offset=OFFSET,
                    timeout_seconds=TIMEOUT, trace=trace, rejected=challenge(trace, task),
                    decision="EXCESS DebugHalt")
