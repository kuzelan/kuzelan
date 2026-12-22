"""Read guest attempts, EL2 decisions and protected state on the pinned v3 layout."""

import socket
import struct
import subprocess

from observer import Remote, kernel_stop, stop_at
from probe import PAGE
from release_walk import CURRENT, Walker
import single_observer
import cpu_profile
import trial_image as image
import trial_policy as policy


def state(remote, entry):
    """Reread physical frames and both slots through the inspected entry identities."""
    remote.ok("Qqemu.PhyMemMode:1")
    mem = Walker(remote.read)
    pages = entry["spaces"]["task"]["pages"]
    node = entry["user"]["slots"][0]["pa"]
    pa = entry["cnodes"][node]["slots"][1]["pa"]
    result = dict(current=mem.words(CURRENT)[0], status=mem.words(entry["user"]["pa"] + 0x340)[0],
                  slots=mem.words(node + 32, 8), notification=mem.words(pa, 5),
                  text=image.digest(mem.fetch(pages[image.TEXT]["pa"], PAGE)),
                  data=image.digest(mem.fetch(pages[image.DATA]["pa"], PAGE)))
    remote.ok("Qqemu.PhyMemMode:0")
    result["cpu"] = cpu_profile.read(remote)
    return result


def decision(remote, name, task):
    pc = policy.KERNEL[name][0]
    regs = kernel_stop(remote, pc)
    opcode = int.from_bytes(remote.read(pc, 4), "little")
    remote.ok("Qqemu.PhyMemMode:1")
    mem = Walker(remote.read)
    event = dict(regs=regs, opcode=opcode, current=mem.words(CURRENT)[0],
                 fault_pc=mem.words(task + 0x110)[0], saved=mem.words(task, 16))
    if name == "result":
        event["error_type"] = mem.words(policy.layout.ERROR_TYPE)[0]
    if name == "fault":
        event["fault"] = mem.words(policy.layout.FAULT, 2)
    remote.ok("Qqemu.PhyMemMode:0")
    return event


def attempt(remote, case, entry):
    return attempt_at(remote, case, entry, image.ENTRY)


def attempt_at(remote, case, entry, site):
    pc, _ = policy.request(case, site)
    regs = stop_at(remote, pc)
    opcode = int.from_bytes(remote.read(pc, 4), "little")
    before = state(remote, entry)
    trace = {name: decision(remote, name, entry["user"]["pa"]) for name in policy.route(case)}
    end = policy.IDLE if case in policy.FATAL else site + 4 * len(image.program(case))
    final = kernel_stop(remote, end) if case in policy.FATAL else stop_at(remote, end)
    return dict(request=regs, opcode=opcode, before=before, kernel=trace,
                final=final, after=state(remote, entry))


def capture(command, directory, env, spec, case):
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, env=env,
                                         stdin=guest, stdout=guest) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.stop("?")
            live = single_observer.capture_entry(remote, spec)
            comparison = single_observer.inspect_entry(live, spec)
            policy.authority(case, comparison)
            trial = attempt(remote, case, live["entry"])
            return dict(live=live, comparison=comparison, trial=trial)
        finally:
            vm.kill()
