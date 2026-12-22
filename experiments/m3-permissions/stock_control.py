"""Retain the original M3.6 counterexample on the unmodified SDK kernel."""

from pathlib import Path
import socket
import struct
import subprocess
import tempfile

import cpu_profile
import guest_abi
import landing_machine
from observer import Remote, stop_at
from probe import PAGE, require
import single_build
import single_observer
import trial_image as image

# Same private page, cache operations and physical timer round trip as the
# original review. Keep the physical timer disabled and restore its value.
PROGRAM = (
    image.BASE, image.NEXT, image.CPU["ctr"], image.CPU["dc_cvau"],
    image.CPU["dc_civac"], image.CPU["dc_cvac"], image.CPU["ic_ivau"],
    image.CPU["cntpct"], image.CPU["cntfrq"], image.CPU["cntp_ctl"], image.CPU["cntp_cval"],
    0xd2800b50, 0xd51be250, 0xd5033fdf, 0xd53be251,  # set 90, ISB, read X17
    0xd51be24f, 0xd5033fdf, 0xd53be252, image.STOP,  # restore, ISB, read X18
)
CONTROL = "9423c45770d257028ac0aa9f2d9614e158edc8b4f017937e3043b9003682fb9d"


def observe(remote, spec):
    remote.stop("?")
    live = single_observer.capture_entry(remote, spec)
    comparison = single_observer._inspect(live, spec, through_wait=False, stock=True)
    require(comparison["verdict"] == "REJECT" and comparison["platform"] == "EXCESS"
            and comparison["installed"] == ["receive"], "expected only platform excess")
    # Inspect the actual timer after each barrier. A readback alone is insufficient.
    observations = []
    for index, value in ((14, 90), (18, 0)):
        regs = stop_at(remote, image.ENTRY + index * 4)
        cpu = cpu_profile.read(remote)
        require(cpu == dict(live["entry"]["cpu"], CNTP_CVAL_EL0=value), "stock timer state")
        observations.append(dict(regs=regs, cpu=cpu))
    require(regs[10] and regs[11] and regs[12:19] == (image.DATA, 62500000, 0, 0, 90, 90, 0),
            "stock CPU control not reproduced")
    return dict(live=live, comparison=comparison, observations=observations, loader_sha256=CONTROL)


def run(m2, prepare, baseline):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        _, board, tools = prepare(m2, work, "release", guest_abi.KERNEL)
        require(all(baseline[k] == v for k, v in tools.items()), "different stock inputs")
        guest_abi.profile((board / "include/kernel/gen_config.h").read_bytes())
        single_build.build(m2, work)
        path = work / "loader.img"
        stock = path.read_bytes()
        require(image.digest(stock) == cpu_profile.STOCK, "different stock v3")
        code = struct.pack(f"<{len(PROGRAM)}I", *PROGRAM)
        text = (stock[-2*PAGE:-2*PAGE+512] + code).ljust(PAGE, b"\0")
        control = stock[:-2*PAGE] + text + stock[-PAGE:]
        require(image.digest(control) == CONTROL
                and landing_machine.prove(text) == baseline["proof"]["landing"], "different stock control")
        spec = baseline["embedded"].copy()
        spec["hashes"] = spec["hashes"].copy()
        spec["hashes"][3] = image.digest(text)
        path.write_bytes(control)
        client, guest = socket.socketpair()
        with client, guest, subprocess.Popen(tools["command"], cwd=work, env=m2["ENV"],
                                             stdin=guest, stdout=guest) as vm:
            guest.close()
            try:
                result = observe(Remote(client), spec)
            finally:
                vm.kill()
        require(path.read_bytes() == control, "stock control changed")
        return result
