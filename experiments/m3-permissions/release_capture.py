"""Measure the release VM at three stops using only debugger execution control and reads."""

from hashlib import sha256
import socket
import struct
import subprocess

from observer import Remote, stop_at
from probe import require
from release_walk import Walker
import schedule_observer


def setup_trace(remote, boot, samples):
    # The sole SVC in the pinned setup loop. Its final call suspends setup.
    trace = []
    for i in range(31):
        regs = stop_at(remote, 0x4000bc)
        if i >= 28:
            remote.ok("Qqemu.PhyMemMode:1")
            samples.append(schedule_observer.sample(Walker(remote.read), boot, i + 1))
            remote.ok("Qqemu.PhyMemMode:0")
        require(regs[6:8] == (0, 2**64 - 1), "expected seL4_Call")
        caps = struct.unpack("<3Q", remote.read(0x405000 + 122 * 8, 24))
        extra = struct.unpack("<2Q", remote.read(0x405000 + 5 * 8, 16))
        trace.append(regs[:2] + caps + regs[2:6] + extra)
        if i < 30:
            require(stop_at(remote, 0x4000c0)[1] >> 12 == 0, f"setup call {i} failed")
    return trace


def capture(command, directory, env):
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, env=env,
                                         stdin=guest, stdout=guest) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.stop("?")
            observations = {}
            for name, pc in (("boot", 0x400000), ("entry", 0x200000), ("wait", 0xffc00111a0)):
                if name == "entry":
                    samples = observations["scheduler"]
                    observations["trace"] = setup_trace(remote, observations["boot"], samples)
                    schedule_observer.validate(samples, observations["boot"])
                if name == "wait":
                    recv = stop_at(remote, 0x200170)
                    require(recv[0] == 1 and recv[7] == 2**64 - 7, "expected receive on slot 1")
                regs = stop_at(remote, pc)
                remote.ok("Qqemu.PhyMemMode:1")
                walker = Walker(remote.read)
                if name == "boot":
                    snapshot = walker.boot()
                    observations["scheduler"] = [schedule_observer.sample(walker, snapshot, 0)]
                else:
                    snapshot = walker.inventory(observations["boot"], waiting=name == "wait")
                # handleUnknownSyscall in the reviewed release kernel.
                snapshot["dispatcher"] = sha256(walker.fetch(0x6001c420, 0xe4)).hexdigest()
                snapshot["stop"] = dict(pc=pc, sp=regs[31], pstate=regs[33])
                observations[name] = snapshot
                remote.ok("Qqemu.PhyMemMode:0")
            return observations
        finally:
            vm.kill()
