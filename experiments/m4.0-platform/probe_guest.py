"""Bind the source-built kernel to the v3 handover and direct permission trials."""

from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import struct
import sys

import candidate
from run import DISABLED, require, sha, sources

HERE = Path(__file__).resolve().parent
M3 = HERE.parent / "m3-permissions"
USER_PAGES = "78f7e2522ce6fb514a24126a329450640a4db78a4aea968ae24e156f88826040"


def load_region(elf, loader):
    """The pinned ELF has one load segment. Include zero-filled BSS in the comparison."""
    if (struct.unpack_from("<Q", elf, 32)[0] != 64 or struct.unpack_from("<HH", elf, 54) != (56, 2)
            or struct.unpack_from("<I", elf, 120)[0] == 1):
        raise ValueError("unexpected program headers")
    kind, _, off, va, pa, size, mem, _ = struct.unpack_from("<II6Q", elf, 64)
    if ((kind, va, pa, pa + mem) != (1, 0xffc0000000, 0x60000000, candidate.BOOT)
            or not 0 < size <= mem or off + size > len(elf)):
        raise ValueError("unexpected kernel segment")
    header = 0xb010
    if struct.unpack_from("<16Q", loader, header) != (
            0x5e14dead14de5ead, len(loader) - header, va, pa + mem, pa + mem + 0x5000,
            pa + mem - 0x400000, 0x400000, 2, pa, mem, 0, 1, pa + mem, 0x5000, mem, 1):
        raise ValueError("unexpected region directory")
    payload = loader[header+128:-0x5000]
    if payload != elf[off:off+size].ljust(mem, b"\0"):
        raise ValueError("kernel payload differs from source build")
    for pc, opcode in candidate.KERNEL.values():
        if struct.unpack_from("<I", payload, pc - va)[0] != opcode:
            raise ValueError("unexpected kernel instruction")
    return sha256(payload).hexdigest()


def prepare_guest(directory):
    sys.path.insert(0, str(M3))
    import release_layout
    release_layout.select(candidate)
    m3 = runpy.run_path(str(M3 / "run.py"))
    m2 = runpy.run_path(str(m3["BOOT_RUNNER"]))
    import guest_abi
    import single_build

    source = directory / "restricted"
    before = m3["source_hashes"]()
    manifest = directory / "manifest.json"
    manifest_hash = sha(manifest)
    inputs = json.loads(manifest.read_text())
    require(inputs["sources"] == sources(), "changed build inputs")

    def guest(m2, work):
        # Prepare only a disposable SDK copy. The old ELF is checked before replacement.
        _, board, tools = m3["prepare"](m2, work, "release", guest_abi.KERNEL)
        require(tools["qemu_sha256"] == inputs["qemu_sha256"], "different emulator")
        for name, digest in DISABLED.items():
            require(sha(source / name) == digest, f"changed candidate {name}")
            if name == "kernel_all_pp.c":
                continue
            dest = {"kernel.elf": "elf/sel4.elf", "gen_config.h": "include/kernel/gen_config.h",
                    "gen_config.json": "include/kernel/gen_config.json"}.get(name, name)
            shutil.copyfile(source / name, board / dest)
            require(sha(board / dest) == digest, f"wrong packaged {name}")
        single_build.build(m2, work)
        loader = (work / "loader.img").read_bytes()
        payload = load_region((board / "elf/sel4.elf").read_bytes(), loader)
        require(payload == candidate.PAYLOAD and sha256(loader[-0x5000:]).hexdigest() == USER_PAGES,
                      "unexpected kernel or user pages")
        tools.update(kernel_sha256=DISABLED["kernel.elf"], config_sha256=DISABLED["gen_config.h"],
                     kernel_payload_sha256=payload, sdk_input_kernel_sha256=guest_abi.KERNEL)
        return tools

    return m3, m2, guest, before, inputs, manifest_hash


def qualify(directory):
    m3, m2, guest, before, inputs, manifest_hash = prepare_guest(directory)
    manifest = directory / "manifest.json"
    import enforcement
    import grant
    from test_grant import challenge

    runs = []
    for name in ("clean", "extra", "restored"):
        record = m3["measure_single"](m2, before, extra=name == "extra", guest=guest)
        runs.append(record)
        print(name, record["comparison"]["verdict"], record["comparison"]["installed"], flush=True)
    grant.compare(*runs)
    rejected = challenge(*runs)
    trials = enforcement.trials(m2, guest, runs[0])
    require(len(rejected) == 52 and len(trials["rejected"]) == 95, "missing controls")
    require(before == m3["source_hashes"]() and inputs["sources"] == sources()
                  and manifest_hash == sha(manifest), "changed evidence or inputs")
    report = dict(build_sha256=manifest_hash, grant_controls=rejected, extra=runs[1],
                  restored=runs[2], **trials)
    (directory / "probe.json").write_text(json.dumps(report, indent=2) + "\n")
    print("PASS M4.0 single-task probe. No kernel implementation proof or transport claim.")
    return m3, m2, guest, report
