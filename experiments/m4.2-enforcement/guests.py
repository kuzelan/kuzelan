"""Construct and inspect the exact M4.2 role images on the M4.0 kernel."""

from contextlib import contextmanager
import socket
import struct
import subprocess
import tempfile
from pathlib import Path

import cpu_profile
import grant
import guest_abi
import landing_machine
from observer import Remote, core_registers, stop_at, kernel_stop
from probe import PAGE, require
import roles
import setup_machine
import single_observer
import single_policy
import trial_image as trial
import trial_observer
import trial_policy

# Service configuration. No payload or host-supplied grant enters this table.
A0, B0, A2, A1 = 0x10000, 0x10001, 0x10200, 0x10100
GRANTS = (A0, B0, A2, A0, B0, B0, A2, 0, A0, A1) + (A0,) * 12 + (B0,)
STORE = {"A": 0xaa, "B": 0xbb, "present": 22, "absent": 0}
# Clean, then exactly one extra send bit. Re-review all five pages on any change.
PINS = {
    "A": ("e95ada744deca45b5626ef3bb7219cab1f3e71e60030553e788c5329b37e3535",
          "f24d77c859f9b3c2fa46104bd72e73b6981a7f7b5db17511040fd87f744cc30f"),
    "B": ("da20a06322f51a1dc442d81459b3587627dbf44d278a9cb9fc16e77cbfec72b9",
          "a4c5d17cb984b22b1d1cce580c6d928cb47c82f45e09a8942542b9ddb6c2dc0b"),
    "present": ("fd8806f00ade744b6c0161392353e8530fcf5cfa42ac4a3dae31ee17be6c2299",
                "ca6d01f4a3cfb995eec98faca4949c8fb528eda70aaa837a3cc174d9320134e8"),
    "absent": ("da3f19aa12096d91cedf84408a6800e0ab5c4998c74f321d1cfde2515059495a",
               "330038627e8ca285de8870a7a3cb9c1bb73a8b81b4d7838988358273e2134a42"),
}


def build(clean, code, role, proof, extra=False):
    base = single_policy.decode_image(clean)
    single_policy.check_calls(single_policy.contract(), base["calls"])
    image, base = grant.specimen(clean) if extra else (clean, base)
    client = role in ("A", "B")
    data = bytearray(trial.INITIAL)
    struct.pack_into("<Q", data, 0x100, STORE[role])
    if not client:
        require(len(GRANTS) <= 32, "grant schedule too long")
        struct.pack_into(f"<{len(GRANTS)}Q", data, 0x108, *GRANTS)
    text = image[-2*PAGE:-2*PAGE+0x200] + code["client" if client else "service"]
    payload = image[:-2*PAGE] + text + data
    require(len(payload) == len(clean), "wrong page size")
    setup, plan = payload[-5*PAGE:-4*PAGE], payload[-4*PAGE:-3*PAGE]
    require(setup_machine.prove_single(setup, plan) == proof["machine"]
            and landing_machine.prove(text) == proof["landing"], "handover changed")
    spec = dict(calls=base["calls"], hashes=base["hashes"][:3] + list(map(trial.digest, (text, data))),
                cpu={k: int(v, 16) for k, v in cpu_profile.contract()["registers"].items()})
    return payload, spec


class Guest:
    def __init__(self, vm, peer, role, payload, spec, extra):
        self.vm, self.role, self.spec = vm, role, spec
        self.remote = Remote(peer)
        self.remote.stop("?")
        self.data = bytearray(payload[-PAGE:])
        live = single_observer.capture_entry(self.remote, spec)
        match = single_observer.inspect_entry(live, spec)
        trial_policy.authority("extra" if extra else "signal", match)
        self.identity = dict(pid=vm.pid, socket=peer.fileno(), role=role,
                             loader=trial.digest(payload),
                             frame=live["entry"]["spaces"]["task"]["pages"][trial.DATA]["pa"])
        self.record = dict(identity=self.identity, live=live, comparison=match, embedded=spec, stops=[])

    def check(self, pc):
        require(self.vm.poll() is None and self.vm.pid == self.identity["pid"]
                and self.remote.stream.fileno() == self.identity["socket"]
                and self.role == self.identity["role"], "changed VM connection")
        regs = core_registers(self.remote)
        require(regs[32] == pc and regs[33] & 31 == 0, "wrong user boundary")

    def write(self, pc, *words):
        # No client-controlled address, count, role, selector or target register.
        offset, count = {trial.ENTRY: (8, 1), roles.READY: (16, 3), roles.SEND: (40, 1)}[pc]
        self.check(pc)
        require(len(words) == count and (pc != roles.SEND or self.role in ("A", "B")),
                "wrong inbox")
        if pc == trial.ENTRY:
            require(1 <= words[0] <= len(trial.CASES), "invalid trial selector")
        value = struct.pack(f"<{count}Q", *words)
        address = trial.DATA + offset
        self.remote.ok(f"M{address:x},{len(value):x}:{value.hex()}")
        observed = self.remote.read(address, len(value))
        require(observed == value, "inbox readback")
        self.data[offset:offset+len(value)] = value
        return struct.unpack(f"<{count}Q", observed)

    def advance(self, pc):
        regs = stop_at(self.remote, pc)
        cpu = cpu_profile.read(self.remote)
        require(cpu == self.spec["cpu"] and regs[19] == trial.DATA, "runtime profile")
        self.record["stops"].append(dict(pc=pc, cpu=cpu, regs=regs))
        return regs

    def check_data(self):
        actual = b"".join(self.remote.read(trial.DATA + i, 512) for i in range(0, PAGE, 512))
        require(actual == self.data, f"unexpected {self.role} page effect")
        return struct.unpack_from("<Q", actual, 40)[0]

    def finish(self):
        self.write(roles.READY, 0, 0, 2**64 - 1)
        live = self.record["live"]
        live["receive"] = self.advance(roles.WAIT)
        self.spec["done"] = trial.digest(self.data)
        single_observer.sample(self.remote, live, "wait", kernel_stop(self.remote, guest_abi.layout.IDLE_PC))
        match = single_observer.verify(live, self.spec)
        trial_policy.authority("signal", match)
        self.record["comparison"] = match


@contextmanager
def boot(directory, command, env, role, images, extra=False):
    payload, spec = images[role, extra]
    require(trial.digest(payload) == PINS[role][int(extra)], "unreviewed role image")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / "loader.img"
        path.write_bytes(payload)
        client, guest = socket.socketpair()
        with client, guest, subprocess.Popen(command, cwd=tmp, env=env, stdin=guest, stdout=guest) as vm:
            guest.close()
            try:
                yield Guest(vm, client, role, payload, spec.copy(), extra)
                require(path.read_bytes() == payload, "loader changed during run")
            finally:
                vm.kill()


def trials(directory, command, env, images, role):
    runs = {}
    for selector, case in enumerate(trial.CASES, 1):
        with boot(directory, command, env, role, images, case == "extra") as vm:
            initial = bytes(vm.data)
            vm.write(trial.ENTRY, selector)
            site = roles.trial_pc(case)
            record = runs[case] = vm.record
            attempt = trial_observer.attempt_at(vm.remote, case, record["live"]["entry"], site)
            verdict = trial_policy.verify_at(case, attempt, vm.spec, site, initial)
            record.update(selector=selector, trial=attempt, decision=verdict)
    base, extra, restored = (runs[k] for k in ("signal", "extra", "restored"))
    require(base["comparison"] == restored["comparison"]
            and base["trial"]["request"][:33] == extra["trial"]["request"][:33]
            == restored["trial"]["request"][:33], "different signal attempt or restoration")
    print(role, len(runs), "trials. Slot 1", [r["decision"] for r in (base, extra, restored)], flush=True)
    return runs
