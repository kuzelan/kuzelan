"""Bounded QEMU GDB remote client over a private socket pair."""

from binascii import unhexlify
from pathlib import Path
import socket
import struct
import subprocess
import sys

from probe import ENTRY, CURRENT, inspect_task, require
from installed import Walker

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/verification"))
from qemu_remote import Remote as Debugger

CORE = struct.Struct("<33QI")


def core_registers(remote):
    """Require X0–X30, SP, PC and PSTATE. QEMU may append other registers."""
    data = unhexlify(remote.packet("g"))
    require(len(data) >= CORE.size, "missing registers")
    return CORE.unpack_from(data)


def stop_at(remote, pc):
    return _stop(remote, pc, (8, 9) if pc == 0xffc00111a0 else (0,))


def kernel_stop(remote, pc):
    return _stop(remote, pc, (8, 9))


def _stop(remote, pc, modes):
    bp = f"1,{pc:x},4"
    remote.ok("Z" + bp)
    remote.stop("c")
    remote.ok("z" + bp)
    regs = core_registers(remote)
    require(regs[32] == pc and regs[33] & 31 in modes,
            f"wrong execution context at {pc:#x}")
    return regs


def entry_bytes(elf):
    """Extract a fingerprint from the executable load segment of a trusted SDK/build ELF."""
    data = elf.read_bytes()
    require(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", data, 18)[0] == 183,
            "expected ELF64 LE AArch64")
    pc, offset = struct.unpack_from("<QQ", data, 24)
    stride, count = struct.unpack_from("<HH", data, 54)
    require(pc == ENTRY and stride == 56 and count <= 32, "unexpected entry layout")
    for i in range(count):
        kind, flags, start, va, _, size = struct.unpack_from("<IIQQQQ", data, offset + stride * i)
        if kind == 1 and flags == 5 and va == pc and size >= 64 and start + size <= len(data):
            return data[start:start + 64]
    raise ValueError("missing executable entry segment")


class Remote(Debugger):
    def at_entry(self, expected):
        self.stop("c")
        sp, pc, pstate = core_registers(self)[31:]
        require(pc == ENTRY and pstate & 31 == 0, "expected AArch64 EL0 entry")
        require(self.read(pc, 64) == expected, "unexpected executable at shared entry")
        return dict(pc=pc, sp=sp)

    def current(self):
        self.ok("Qqemu.PhyMemMode:1")
        return int.from_bytes(self.read(CURRENT, 8), "little")


def capture(command, directory, env, monitor, task, *, full=False):
    require(len(task) == len(monitor) == 64 and task != monitor, "ambiguous executable")
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, env=env,
                                         stdin=guest, stdout=guest) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.stop("?")
            breakpoint = f"1,{ENTRY:x},4"
            remote.ok("Z" + breakpoint)
            monitor_regs = remote.at_entry(monitor)
            if full:
                monitor_ptr = remote.current()
                remote.ok("Qqemu.PhyMemMode:0")
            remote.ok("z" + breakpoint)
            remote.stop("s")  # Step only the identified monitor instruction.
            remote.ok("Z" + breakpoint)
            task_regs = remote.at_entry(task)
            task_ptr = remote.current()
            sample = inspect_task(remote.read, task)
            if not full:
                return sample
            inventory = Walker(remote.read).inventory(task_ptr, monitor_ptr)
            inventory["entry"] = dict(task=task_regs, monitor=monitor_regs)
            return sample, inventory
        finally:
            vm.kill()  # Dispose of the paused guest without executing the task.
