"""Record every request the read service receives and every reply it returns.

The service's code is the same in every image, except for one word of `init` in the
changed fixtures, so its addresses are pinned here. All programs share virtual
addresses, so each stop is matched to a thread as well.
"""

import copy
import runpy
import socket
import subprocess
import time

from authority import EXPERIMENTS, M51
from observe import (PPTR_BASE, START_THREADS, Remote, Walker, breakpoint, core_registers,
                     current, entry_authority, installed, qemu_command)
from policy import Mismatch, require

VALUES = runpy.run_path(str(EXPERIMENTS / "m5.1-values/observe.py"))
frame = VALUES["frame"]
PROTECTED = VALUES["M51O"]["PROTECTED"]
RETURN = 0x20021c  # the only ret in protected, and no branch leaves the function
TRACE_COUNT = VALUES["M51O"]["TRACE_COUNT_VA"]
TABLE = 48  # six cells of two 32-bit words
CHANNELS = {"A": 3, "B": 4}
STOPS = 256  # A client can pass the same addresses in its own code, for example in a loop.


def follow(remote, children, ends):
    """Return the service's calls in order, once each client has reached its end address."""
    roles = {child["tcb"]: role for role, child in children.items()}
    callers = {(PPTR_BASE + children[role]["tcb"], 0, 0): role for role in ends}
    service, waiting, calls = children["service"], set(ends), []
    stops = {PROTECTED, RETURN, *ends.values()}
    for pc in stops:
        remote.ok(f"Z1,{pc:x},4")
    for _ in range(STOPS):
        remote.stop("c")
        regs = core_registers(remote)
        pc, role = regs[32], roles.get(current(remote))
        require(role and pc in stops and regs[33] & 31 == 0, f"unknown stop at {pc:#x}")
        if role == "service" and pc in (PROTECTED, RETURN):
            remote.ok("Qqemu.PhyMemMode:1")
            memory = Walker(remote.read)
            words = memory.words(service["ipc_frame"] + 8, 2)
            caller = callers.get(memory.words(service["leaf"][4]["pa"], 3))
            remote.ok("Qqemu.PhyMemMode:0")
            if pc == PROTECTED:
                require(caller and regs[0] == CHANNELS[caller], "channel and caller differ")
                require(not calls or "reply" in calls[-1], "request before the last reply")
                calls.append(dict(caller=caller, channel=regs[0], request=(regs[1], words[0])))
            else:
                require(calls and "reply" not in calls[-1] and calls[-1]["caller"] == caller,
                        "reply without its request")
                calls[-1]["reply"] = (regs[0], *words)
        elif pc == ends.get(role):
            waiting.discard(role)
            if not waiting:
                return calls
        remote.ok(f"z1,{pc:x},4")
        remote.stop("s")
        remote.ok(f"Z1,{pc:x},4")
    raise Mismatch(f"{sorted(waiting)} did not finish within {STOPS} stops")


def history(directory, qemu_sha, baseline, clients):
    """Boot an image and watch the service. Each client is its end address, array and length."""
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            snapshot = installed(remote, priorities=M51["PRIORITIES"])
            require(snapshot == baseline, "installed rights differ from the checked snapshot")
            calls = follow(remote, snapshot["children"],
                           {role: end for role, (end, _, _) in clients.items()})
            remote.ok("Qqemu.PhyMemMode:1")
            memory = Walker(remote.read)
            store = memory.fetch(snapshot["store_frame"], 4096)
            require(not any(store[TABLE:]), "store page holds more than the table")
            return dict(
                calls=calls,
                results={role: memory.words(frame(snapshot, role, array), words)
                         for role, (_, array, words) in clients.items()},
                trace_count=memory.words(frame(snapshot, "service", TRACE_COUNT))[0],
                store=store[:TABLE].hex())
        finally:
            vm.kill()


def altered_history(directory, qemu_sha, clean, clients):
    """Watch the M6.5 image, in which A also holds B's call capability in slot 76.

    The M5 check refuses it. Each thread's capabilities and mappings must otherwise equal
    the clean snapshot, which then gives the addresses to watch.
    """
    expected = copy.deepcopy(clean)
    expected["children"]["A"]["leaf"][76] = expected["children"]["B"]["leaf"][75]
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            for role in expected["children"]:
                entry_authority(remote, expected, role)
            calls = follow(remote, expected["children"],
                           {role: end for role, (end, _, _) in clients.items()})
            remote.ok("Qqemu.PhyMemMode:1")
            memory = Walker(remote.read)
            return dict(calls=calls, results={
                role: memory.words(frame(expected, role, array), words)
                for role, (_, array, words) in clients.items()})
        finally:
            vm.kill()
