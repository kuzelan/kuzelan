"""Direct CNode Mint and SIMD attempts on the pinned M5.1 client CSpaces."""

import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M53 = ROOT / "experiments/m5.3-enforcement"
M53_DIRECT = ROOT / "experiments/m5.3-direct"
sys.path.insert(0, str(M53))
import run as m53  # noqa: E402
sys.path.insert(0, str(M53_DIRECT))
import direct as prior  # noqa: E402

START_THREADS = 0x220D88
CNODE_MINT = 22  # pinned restricted invocations_all.json
CNODE_DECODER = 0xFFC0019680
MINT_DST = 76  # empty leaf slot on clean A
MINT_SRC = 75  # A's existing protected-call cap
MINT_SOURCE_ROOT = 3  # valid A VSpace cap; no CNode root is reachable
MINT_RIGHTS = 15
REQUESTED_B_BADGE = (1 << 63) | 4
IPC_MSG4_OFFSET = (1 + 4) * 8
IPC_MSG5_OFFSET = (1 + 5) * 8
IPC_EXTRA0_OFFSET = (1 + 120 + 1) * 8
SIMD_OPCODE = bytes.fromhex("40e7024f")  # MOVI V0.16B,#0x5a
SIMD_ESR = 0x1FE00000


def reachable(snapshot):
    """Exhaust this two-level installed user CSpace by its radix and guards."""
    children = snapshot["children"]
    result = {}
    for role, badge in (("A", 3), ("B", 4)):
        child = children[role]
        root, leaf_root, leaf = child["root"], child["leaf_root"], child["leaf"]
        m53.require(root["type"] == "cnode" and root["radix"] == 6
                    and root["guard"] == root["guard_bits"] == 0,
                    f"{role}: root CSpace shape changed")
        m53.require(leaf_root["type"] == "cnode" and leaf_root["radix"] == 9
                    and leaf_root["guard"] == 0 and leaf_root["guard_bits"] == 49,
                    f"{role}: leaf CSpace path changed")
        m53.require(set(leaf) == {1, 3, 4, 75}
                    and not any(cap["type"] == "cnode" for cap in leaf.values()),
                    f"{role}: a CNode cap is invocable")
        m53.require(leaf[75] == dict(type="endpoint", pa=snapshot["endpoint"],
                                     badge=(1 << 63) | badge,
                                     rights=["send", "grant_reply"]),
                    f"{role}: call binding or rights changed")
        result[role] = {"reachable_nonnull_cptrs": sorted(leaf),
                        "cnode_cptrs": [], "call_badge": leaf[75]["badge"],
                        "call_rights": leaf[75]["rights"]}
    m53.require(all(cap["badge"] != ((1 << 63) | 4)
                for cap in children["A"]["leaf"].values()
                if cap["type"] == "endpoint"),
                "A has B's installed endpoint badge")
    return result


def _boot(directory, qemu_sha, baseline, priorities):
    command = m53.qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    vm = subprocess.Popen(command, cwd=directory, stdin=guest,
                          stdout=guest, stderr=subprocess.PIPE)
    guest.close()
    try:
        remote = m53.Remote(client)
        remote.deadline = time.monotonic() + 90
        remote.stop("?")
        m53.breakpoint(remote, START_THREADS)
        snapshot = m53.installed(remote, priorities=priorities)
        m53.require(json.loads(json.dumps(snapshot)) == baseline,
                    "Mint/FP trial installed authority changed")
        m53.check_intended(json.loads(json.dumps(snapshot)))
        reachable(snapshot)
        return command, client, vm, remote, snapshot
    except Exception:
        vm.kill()
        client.close()
        vm.wait(timeout=5)
        raise


def _completion(remote, snapshot, role):
    done = m53.A_DONE if role == "A" else prior.B_DONE
    child = snapshot["children"][role]
    for _ in range(48):
        regs = m53.breakpoint(remote, done)
        if m53.current(remote) == child["tcb"]:
            break
        remote.stop("s")
    else:
        raise m53.Mismatch(f"{role}: normal completion missing")
    expected = (m53.RESPONSE_TAG, 1, 0) if role == "A" else (m53.RESPONSE_TAG, 2, 22)
    m53.require(regs[32] == done and regs[33] & 31 == 0
                and regs[1:4] == expected,
                f"{role}: wrong normal reply before direct attempt")
    m53.entry_authority(remote, snapshot, role)
    m53.require(m53.read_cpu(remote) == m53.EXPECTED
                and prior.extra_cpu(remote) == prior.EXPECTED_EXTRA_CPU,
                f"{role}: processor settings changed")
    m53.require(remote.read(done, 4) == bytes.fromhex("c0035fd6"),
                f"{role}: wrong original return opcode")
    service_frame = snapshot["children"]["service"]["space"][0x201000]["pa"]
    count = prior.trace_bytes(remote, service_frame)
    store = prior.store_bytes(remote, snapshot["store_frame"])
    m53.require(count == (3 if role == "A" else 2)
                and store == prior.EXPECTED_STORE_SHA,
                f"{role}: normal service history missing")
    return done, child, service_frame, count, store


def mint_attempt(directory, qemu_sha, baseline, priorities):
    """Request CNodeMint with A's cap as source; require rejection before decoder."""
    command, client, vm, remote, snapshot = _boot(directory, qemu_sha, baseline, priorities)
    try:
        done, a, service_frame, count, store = _completion(remote, snapshot, "A")
        m53.require(MINT_DST not in a["leaf"] and 0 not in a["leaf"],
                    "A destination or attempted CNode CPtr is occupied")
        ipc = 0xFFFFFFF000
        for offset, value in ((IPC_MSG4_OFFSET, MINT_RIGHTS),
                              (IPC_MSG5_OFFSET, REQUESTED_B_BADGE),
                              (IPC_EXTRA0_OFFSET, MINT_SOURCE_ROOT)):
            remote.ok(f"M{ipc + offset:x},8:{struct.pack('<Q', value).hex()}")
            m53.require(remote.read(ipc + offset, 8) == struct.pack("<Q", value),
                        "Mint IPC argument injection failed")
        remote.ok(f"M{done:x},4:{m53.CALL_FROM_A.hex()}")
        tag = (CNODE_MINT << 12) | (1 << 7) | 6
        for number, value in ((0, 0), (1, tag), (2, MINT_DST), (3, 64),
                              (4, MINT_SRC), (5, 64), (6, 0), (7, 2**64 - 1)):
            remote.ok(f"P{number:x}=" + struct.pack("<Q", value).hex())
        args = m53.core_registers(remote)
        m53.require(args[:8] == (0, tag, MINT_DST, 64, MINT_SRC, 64, 0, 2**64 - 1)
                    and remote.read(done, 4) == m53.CALL_FROM_A,
                    "Mint syscall issue operands differ")
        for pc in (m53.INVALID_CAP, m53.LOOKUP_FAIL, CNODE_DECODER):
            remote.ok(f"Z1,{pc:x},4")
        remote.stop("c")
        first = m53.core_registers(remote)
        for pc in (m53.INVALID_CAP, m53.LOOKUP_FAIL, CNODE_DECODER):
            remote.ok(f"z1,{pc:x},4")
        m53.require(first[32] == m53.INVALID_CAP
                    and m53.current(remote) == a["tcb"],
                    "Mint reached CNode decoder or failed at a different boundary")
        remote.ok("Qqemu.PhyMemMode:1")
        try:
            saved_pc = int.from_bytes(remote.read(a["tcb"] + 0x110, 8), "little")
            saved_cptr = int.from_bytes(remote.read(a["tcb"], 8), "little")
        finally:
            remote.ok("Qqemu.PhyMemMode:0")
        m53.require(saved_pc == done and saved_cptr == 0,
                    "Mint rejection did not originate at A's null CNode CPtr")
        error = m53.kernel_stop(remote, m53.ERROR_RETURN)
        m53.require(error[0] == 3 and m53.current(remote) == a["tcb"],
                    "Mint attempt lacked syscall error")
        remote.ok("Qqemu.PhyMemMode:1")
        try:
            error_type = int.from_bytes(remote.read(m53.ERROR_TYPE, 8), "little")
            slots = m53.Walker(remote.read).slots(a["leaf_root"]["pa"], 512)
        finally:
            remote.ok("Qqemu.PhyMemMode:0")
        m53.require(error_type == 2 and slots == a["leaf"]
                    and MINT_DST not in slots,
                    "Mint attempt changed installed A authority")
        m53.require(prior.trace_bytes(remote, service_frame) == count
                    and prior.store_bytes(remote, snapshot["store_frame"]) == store,
                    "Mint attempt changed service state")
        return dict(command=command, role="A", label=CNODE_MINT, tag=tag,
                    destination=MINT_DST, source=MINT_SRC,
                    requested_rights=MINT_RIGHTS, requested_badge=REQUESTED_B_BADGE,
                    offered_extra_root=MINT_SOURCE_ROOT,
                    first_branch=first[32], cnode_decoder=CNODE_DECODER,
                    error_branch=m53.ERROR_RETURN, error_type=error_type,
                    saved_pc=saved_pc, saved_cptr=saved_cptr,
                    destination_installed=False, reachable=reachable(snapshot),
                    service_count=count, store_sha256=store,
                    result="null CNode CPtr rejected before Mint decoder")
    finally:
        vm.kill()
        vm.wait(timeout=5)
        client.close()


def simd_fault(directory, qemu_sha, baseline, priorities, role):
    """Observe the first MOVI SIMD fault from a pinned client."""
    m53.require(role in ("A", "B"), "unknown SIMD role")
    command, client, vm, remote, snapshot = _boot(directory, qemu_sha, baseline, priorities)
    try:
        done, child, service_frame, count, store = _completion(remote, snapshot, role)
        remote.ok(f"M{done:x},4:{SIMD_OPCODE.hex()}")
        m53.require(remote.read(done, 4) == SIMD_OPCODE,
                    "SIMD opcode injection failed")
        trap = m53.kernel_stop(remote, prior.VCPU_FAULT)
        m53.require(trap[0] == SIMD_ESR and m53.current(remote) == child["tcb"],
                    f"{role}: SIMD instruction did not trap")
        remote.ok("Qqemu.PhyMemMode:1")
        try:
            saved_pc = int.from_bytes(remote.read(child["tcb"] + 0x110, 8), "little")
        finally:
            remote.ok("Qqemu.PhyMemMode:0")
        m53.require(saved_pc == done, f"{role}: SIMD trap PC differs")
        fault = m53.kernel_stop(remote, prior.HANDLE_FAULT)
        m53.require(fault[0] == (1 << 39) + child["tcb"]
                    and m53.current(remote) == child["tcb"],
                    f"{role}: SIMD fault belongs to another task")
        remote.ok("Qqemu.PhyMemMode:1")
        try:
            fault_word = int.from_bytes(remote.read(prior.FAULT_WORD_PA, 8), "little")
        finally:
            remote.ok("Qqemu.PhyMemMode:0")
        m53.require(fault_word == (SIMD_ESR << 32) | 8,
                    f"{role}: wrong SIMD fault word")
        m53.require(prior.trace_bytes(remote, service_frame) == count
                    and prior.store_bytes(remote, snapshot["store_frame"]) == store,
                    f"{role}: SIMD attempt changed service state")
        return dict(command=command, role=role, opcode=SIMD_OPCODE.hex(),
                    done_pc=done, saved_pc=saved_pc, trap_pc=prior.VCPU_FAULT,
                    esr=trap[0], fault_pc=prior.HANDLE_FAULT,
                    fault_word=fault_word, service_count=count,
                    store_sha256=store,
                    result="first EL0 SIMD MOVI attempt faulted; later completion unobserved")
    finally:
        vm.kill()
        vm.wait(timeout=5)
        client.close()
