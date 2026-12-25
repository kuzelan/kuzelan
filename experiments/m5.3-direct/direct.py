"""B direct-store fault controls on the source-pinned M5.1 image."""

from binascii import unhexlify
from hashlib import sha256
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M53 = ROOT / "experiments/m5.3-enforcement"
sys.path.insert(0, str(M53))
import run as m53  # noqa: E402

B_DONE = 0x20006C  # Pinned B ELF init return after B0.
START_THREADS = 0x220D88
VCPU_FAULT = 0xFFC001C2B0  # Pinned restricted kernel handleVCPUFault.
HANDLE_FAULT = 0xFFC001BC00
UNKNOWN_SYSCALL = 0xFFC001C050
FAULT_WORD_PA = 0x600271A0
EXPECTED_STORE_SHA = "d04d6e325ccc4b475b34590077f36d5ff1e9083d4e82d9b9285666fb840f6bab"
EXPECTED_EXTRA_CPU = {"CPACR_EL1": 0x300000, "CPTR_EL2": 0x401037FF}
EXPECTED_MONITOR_CPU = {"CPACR_EL1": 0x300000, "CPTR_EL2": 0x401033FF}


def extra_cpu(remote):
    """Resolve two additional AArch64 registers by the pinned QEMU XML."""
    data = bytearray()
    for _ in range(64):
        part = remote.packet(f"qXfer:features:read:system-registers.xml:{len(data):x},300")
        m53.require(part[:1] in (b"m", b"l") and 1 < len(part) <= 769,
                    "incomplete processor register description")
        data.extend(part[1:])
        if part[:1] == b"l":
            break
    else:
        raise m53.Mismatch("oversize processor register description")
    try:
        items = ET.fromstring(data).findall("reg")
    except ET.ParseError as exc:
        raise m53.Mismatch("malformed processor register description") from exc
    wanted = ("CPACR_EL1", "CPTR_EL2")
    numbers = {}
    for item in items:
        name = item.get("name")
        if name in wanted:
            m53.require(item.get("bitsize") == "64" and name not in numbers,
                        f"ambiguous {name} register")
            numbers[name] = int(item.attrib["regnum"])
    m53.require(set(numbers) == set(wanted) and len(set(numbers.values())) == 2,
                "missing processor register")
    result = {}
    for name, number in numbers.items():
        packet = remote.packet(f"p{number:x}")
        m53.require(len(packet) == 16, f"short {name} register")
        result[name] = int.from_bytes(unhexlify(packet), "little")
    return result


def store_bytes(remote, frame):
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        return sha256(remote.read(frame, 48)).hexdigest()
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def trace_bytes(remote, frame):
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        return int.from_bytes(remote.read(frame + 0x488, 8), "little")
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def cpu_switches(directory, qemu_sha, baseline, priorities):
    """Read CPACR and CPTR at the pinned A/B/service workload stops."""
    command = m53.qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = m53.Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            m53.breakpoint(remote, START_THREADS)
            snapshot = m53.installed(remote, priorities=priorities)
            m53.require(json.loads(json.dumps(snapshot)) == baseline,
                        "processor switch image installed authority changed")
            active = {pc for _, pc in m53.STOPS}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            trace = []
            other = []
            for attempt in range(48):
                remote.stop("c")
                regs = m53.core_registers(remote)
                pc = regs[32]
                tcb = m53.current(remote)
                role = next((name for name, child in snapshot["children"].items()
                             if child["tcb"] == tcb), None)
                m53.require(pc in active and role is not None and regs[33] & 31 == 0,
                            f"processor switch {attempt}: unexpected stop")
                remote.ok(f"z1,{pc:x},4")
                baseline_cpu = m53.read_cpu(remote)
                added_cpu = extra_cpu(remote)
                m53.require(baseline_cpu == m53.EXPECTED,
                            f"processor switch {attempt}: base CPU policy differs")
                m53.require(added_cpu == (EXPECTED_MONITOR_CPU if role == "monitor"
                                           else EXPECTED_EXTRA_CPU),
                            f"processor switch {attempt}: {role} CPACR/CPTR differs")
                unchanged = m53.sampled_authority(remote, snapshot)
                if (role, pc) in m53.STOPS:
                    trace.append(dict(role=role, pc=pc, cpu=baseline_cpu,
                                      extra_cpu=added_cpu,
                                      installed_unchanged=unchanged))
                else:
                    other.append(dict(role=role, pc=pc, extra_cpu=added_cpu))
                remote.stop("s")
                remote.ok(f"Z1,{pc:x},4")
                if len(trace) == len(m53.STOPS):
                    break
            else:
                raise m53.Mismatch("processor A0/B0/A2 switch sequence incomplete")
            m53.check_switches(trace)
            m53.require({item["role"] for item in trace} == {"A", "B", "service"},
                        "processor trial missed a user role")
            return dict(command=command, switches=trace, other_stops=other)
        finally:
            vm.kill()


def b_store_fault(directory, qemu_sha, baseline, priorities, case):
    """Inject one EL0 load or store at B's normal return and see kernel fault."""
    m53.require(case in ("store_read", "store_write"), "unknown B direct trial")
    opcode = m53.READ_FROM_X12 if case == "store_read" else m53.WRITE_TO_X12
    command = m53.qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = m53.Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            m53.breakpoint(remote, START_THREADS)
            snapshot = m53.installed(remote, priorities=priorities)
            m53.require(json.loads(json.dumps(snapshot)) == baseline,
                        "B direct trial installed authority changed")
            m53.check_intended(json.loads(json.dumps(snapshot)))
            b = snapshot["children"]["B"]
            m53.require(0x40000000 not in b["space"], "B has a direct store mapping")
            for _ in range(48):
                regs = m53.breakpoint(remote, B_DONE)
                if m53.current(remote) == b["tcb"]:
                    break
                remote.stop("s")
            else:
                raise m53.Mismatch("B0 completion missing in direct trial")
            m53.require(regs[32] == B_DONE and regs[33] & 31 == 0
                        and regs[1:4] == (m53.RESPONSE_TAG, 2, 22),
                        "wrong B0 completion or reply")
            m53.entry_authority(remote, snapshot, "B")
            m53.require(m53.read_cpu(remote) == m53.EXPECTED,
                        "B direct trial CPU profile changed")
            cpu = extra_cpu(remote)
            original = remote.read(B_DONE, 4)
            m53.require(original == bytes.fromhex("c0035fd6"),
                        "wrong B return opcode")
            service_frame = snapshot["children"]["service"]["space"][0x201000]["pa"]
            before_count = trace_bytes(remote, service_frame)
            before_store = store_bytes(remote, snapshot["store_frame"])
            m53.require(before_count == 2 and before_store == EXPECTED_STORE_SHA,
                        "normal A0/B0 history or store state missing")
            remote.ok(f"M{B_DONE:x},4:{opcode.hex()}")
            m53.require(remote.read(B_DONE, 4) == opcode,
                        "B direct instruction injection failed")
            remote.ok("Pc=" + struct.pack("<Q", m53.STORE).hex())
            if case == "store_write":
                remote.ok("Pa=" + struct.pack("<Q", 0x5A).hex())
            requested = m53.core_registers(remote)
            m53.require(requested[12] == m53.STORE
                        and (case != "store_write" or requested[10] == 0x5A),
                        "B direct trial operand registers differ")
            call = m53.kernel_stop(remote, m53.VM_FAULT)
            m53.require(call[0] == (1 << 39) + b["tcb"] and call[1] == 0
                        and m53.current(remote) == b["tcb"],
                        "B data fault belongs to another task")
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                saved_pc = int.from_bytes(remote.read(b["tcb"] + 0x110, 8), "little")
                saved_x12 = int.from_bytes(remote.read(b["tcb"] + 12 * 8, 8), "little")
                saved_x10 = int.from_bytes(remote.read(b["tcb"] + 10 * 8, 8), "little")
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            m53.require(saved_pc == B_DONE and saved_x12 == m53.STORE
                        and (case != "store_write" or saved_x10 == 0x5A),
                        "B fault did not originate at injected access")
            decision = m53.kernel_stop(remote, m53.VM_RECORD)
            m53.require((decision[2], decision[3]) == m53.fault(case),
                        f"wrong B {case} kernel fault")
            after_store = store_bytes(remote, snapshot["store_frame"])
            after_count = trace_bytes(remote, service_frame)
            m53.require(after_store == before_store and after_count == before_count,
                        "B denied access changed store or service trace")
            return dict(command=command, case=case, role="B", done_pc=B_DONE,
                        original_opcode=original.hex(), injected_opcode=opcode.hex(),
                        saved_pc=saved_pc, saved_x12=saved_x12, saved_x10=saved_x10,
                        kernel_fault=m53.VM_FAULT, kernel_record=m53.VM_RECORD,
                        fault_word=decision[2], far=decision[3],
                        cpu=cpu, service_trace_before=before_count,
                        service_trace_after=after_count,
                        store_before=before_store, store_after=after_store,
                        result="kernel VM fault before B direct store access completed")
        finally:
            vm.kill()


def notification_send_denied(directory, qemu_sha, baseline, priorities, role):
    """A client attempts Send on its installed receive-only notification cap."""
    m53.require(role in ("A", "B"), "unknown notification sender")
    done = m53.A_DONE if role == "A" else B_DONE
    completed = 3 if role == "A" else 2
    command = m53.qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = m53.Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            m53.breakpoint(remote, START_THREADS)
            snapshot = m53.installed(remote, priorities=priorities)
            m53.require(json.loads(json.dumps(snapshot)) == baseline,
                        "notification trial installed authority changed")
            m53.check_intended(json.loads(json.dumps(snapshot)))
            child = snapshot["children"][role]
            cap = child["leaf"][1]
            m53.require(cap == dict(type="notification", pa=child["bound_notification"],
                                    badge=0, rights=["receive"]),
                        f"{role} notification authority not receive-only")
            for _ in range(48):
                regs = m53.breakpoint(remote, done)
                if m53.current(remote) == child["tcb"]:
                    break
                remote.stop("s")
            else:
                raise m53.Mismatch(f"{role} completion missing in notification trial")
            m53.require(regs[32] == done and regs[33] & 31 == 0,
                        f"wrong {role} notification trial stop")
            m53.entry_authority(remote, snapshot, role)
            m53.require(m53.read_cpu(remote) == m53.EXPECTED,
                        "notification trial CPU policy changed")
            original = remote.read(done, 4)
            m53.require(original == bytes.fromhex("c0035fd6"),
                        f"wrong {role} return opcode in notification trial")
            service_frame = snapshot["children"]["service"]["space"][0x201000]["pa"]
            before_count = trace_bytes(remote, service_frame)
            before_store = store_bytes(remote, snapshot["store_frame"])
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                before_notification = remote.read(cap["pa"], 64).hex()
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            m53.require(before_count == completed and before_store == EXPECTED_STORE_SHA,
                        f"normal history missing before {role} notification attempt")
            remote.ok(f"M{done:x},4:{m53.CALL_FROM_A.hex()}")
            m53.require(remote.read(done, 4) == m53.CALL_FROM_A,
                        "notification SVC injection failed")
            for number, value in ((0, 1), (1, 0), (2, 0), (3, 0),
                                  (4, 0), (5, 0), (6, 0), (7, 2**64 - 5)):
                remote.ok(f"P{number:x}=" + struct.pack("<Q", value).hex())
            request = m53.core_registers(remote)
            m53.require(request[:8] == (1, 0, 0, 0, 0, 0, 0, 2**64 - 5),
                        "notification send operands differ")
            remote.ok(f"Z1,{m53.INVALID_CAP:x},4")
            remote.ok(f"Z1,{m53.LOOKUP_FAIL:x},4")
            remote.stop("c")
            invalid = m53.core_registers(remote)
            remote.ok(f"z1,{m53.INVALID_CAP:x},4")
            remote.ok(f"z1,{m53.LOOKUP_FAIL:x},4")
            m53.require(invalid[32] == m53.INVALID_CAP
                        and m53.current(remote) == child["tcb"]
                        and invalid[33] & 31 in (8, 9),
                        "notification send missed receive-only capability check")
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                saved_pc = int.from_bytes(remote.read(child["tcb"] + 0x110, 8), "little")
                saved_cptr = int.from_bytes(remote.read(child["tcb"], 8), "little")
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            m53.require(saved_pc == done and saved_cptr == 1,
                        f"invalid send did not originate at {role} slot 1")
            error = m53.kernel_stop(remote, m53.ERROR_RETURN)
            m53.require(error[0] == 3 and m53.current(remote) == child["tcb"],
                        "kernel did not return notification send error")
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                error_type = int.from_bytes(remote.read(m53.ERROR_TYPE, 8), "little")
                after_notification = remote.read(cap["pa"], 64).hex()
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            after_count = trace_bytes(remote, service_frame)
            after_store = store_bytes(remote, snapshot["store_frame"])
            m53.require(error_type == 2 and before_notification == after_notification
                        and before_count == after_count and before_store == after_store,
                        "denied notification send changed kernel object or service")
            return dict(command=command, role=role, case="notification_send",
                        cptr=1, syscall=-5, original_opcode=original.hex(),
                        injected_opcode=m53.CALL_FROM_A.hex(), saved_pc=saved_pc,
                        saved_cptr=saved_cptr, invalid_cap_branch=invalid[32],
                        error_branch=m53.ERROR_RETURN, kernel_error=error[0],
                        kernel_error_type=error_type, notification_pa=cap["pa"],
                        notification_before=before_notification,
                        notification_after=after_notification,
                        service_trace_before=before_count, service_trace_after=after_count,
                        store_before=before_store, store_after=after_store,
                        result=f"kernel rejected send on {role} receive-only notification cap")
        finally:
            vm.kill()


def processor_denied(directory, qemu_sha, baseline, priorities, case):
    """Execute one pinned EL0 cache or physical-timer opcode in a disposable VM."""
    cpu_ops = m53.trial_policy.image.CPU
    expected = m53.trial_policy.SYNDROMES
    m53.require(case in cpu_ops and case in expected, "unknown processor trial")
    opcode = struct.pack("<I", cpu_ops[case])
    command = m53.qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = m53.Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            m53.breakpoint(remote, START_THREADS)
            snapshot = m53.installed(remote, priorities=priorities)
            m53.require(json.loads(json.dumps(snapshot)) == baseline,
                        f"{case}: installed authority changed")
            m53.check_intended(json.loads(json.dumps(snapshot)))
            a = snapshot["children"]["A"]
            for _ in range(48):
                regs = m53.breakpoint(remote, m53.A_DONE)
                if m53.current(remote) == a["tcb"]:
                    break
                remote.stop("s")
            else:
                raise m53.Mismatch(f"{case}: A2 completion missing")
            m53.require(regs[32] == m53.A_DONE and regs[33] & 31 == 0,
                        f"{case}: wrong user stop")
            m53.entry_authority(remote, snapshot, "A")
            m53.require(m53.read_cpu(remote) == m53.EXPECTED,
                        f"{case}: CPU policy changed")
            original = remote.read(m53.A_DONE, 4)
            m53.require(original == bytes.fromhex("c0035fd6"),
                        f"{case}: wrong A return opcode")
            before_store = store_bytes(remote, snapshot["store_frame"])
            m53.require(before_store == EXPECTED_STORE_SHA,
                        f"{case}: normal A0/B0/A2 store missing")
            remote.ok(f"M{m53.A_DONE:x},4:{opcode.hex()}")
            m53.require(remote.read(m53.A_DONE, 4) == opcode,
                        f"{case}: injected opcode differs")
            remote.ok("Pa=" + struct.pack("<Q", 0x5A).hex())
            remote.ok("Pc=" + struct.pack("<Q", 0x201000).hex())
            operands = m53.core_registers(remote)
            m53.require(operands[10] == 0x5A and operands[12] == 0x201000,
                        f"{case}: processor operands differ")
            trap = m53.kernel_stop(remote, VCPU_FAULT)
            m53.require(trap[0] == expected[case]
                        and m53.current(remote) == a["tcb"],
                        f"{case}: missing expected processor trap")
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                saved_pc = int.from_bytes(remote.read(a["tcb"] + 0x110, 8), "little")
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            m53.require(saved_pc == m53.A_DONE,
                        f"{case}: trap did not originate at injected opcode")
            fault = m53.kernel_stop(remote, HANDLE_FAULT)
            m53.require(fault[0] == (1 << 39) + a["tcb"]
                        and m53.current(remote) == a["tcb"],
                        f"{case}: fault belongs to another task")
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                fault_word = int.from_bytes(remote.read(FAULT_WORD_PA, 8), "little")
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            m53.require(fault_word == (expected[case] << 32) | 8,
                        f"{case}: wrong kernel processor fault word")
            after_store = store_bytes(remote, snapshot["store_frame"])
            m53.require(after_store == before_store,
                        f"{case}: service store changed during processor trap")
            return dict(command=command, role="A", case=case,
                        opcode=opcode.hex(), done_pc=m53.A_DONE, saved_pc=saved_pc,
                        trap_pc=VCPU_FAULT, esr=trap[0], fault_pc=HANDLE_FAULT,
                        fault_word=fault_word, store_before=before_store,
                        store_after=after_store,
                        result="kernel trapped EL0 processor operation")
        finally:
            vm.kill()


def debug_halt_denied(directory, qemu_sha, baseline, priorities):
    """Try the debug halt syscall from A on the release M5 kernel."""
    command = m53.qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = m53.Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            m53.breakpoint(remote, START_THREADS)
            snapshot = m53.installed(remote, priorities=priorities)
            m53.require(json.loads(json.dumps(snapshot)) == baseline,
                        "debug-halt trial installed authority changed")
            m53.check_intended(json.loads(json.dumps(snapshot)))
            a = snapshot["children"]["A"]
            for _ in range(48):
                regs = m53.breakpoint(remote, m53.A_DONE)
                if m53.current(remote) == a["tcb"]:
                    break
                remote.stop("s")
            else:
                raise m53.Mismatch("A2 completion missing before debug-halt trial")
            m53.require(regs[32] == m53.A_DONE and regs[33] & 31 == 0,
                        "wrong debug-halt user stop")
            m53.entry_authority(remote, snapshot, "A")
            m53.require(m53.read_cpu(remote) == m53.EXPECTED,
                        "debug-halt trial CPU policy changed")
            original = remote.read(m53.A_DONE, 4)
            m53.require(original == bytes.fromhex("c0035fd6"),
                        "wrong A return opcode before debug halt")
            before_store = store_bytes(remote, snapshot["store_frame"])
            m53.require(before_store == EXPECTED_STORE_SHA,
                        "normal A0/B0/A2 store missing before debug halt")
            remote.ok(f"M{m53.A_DONE:x},4:{m53.CALL_FROM_A.hex()}")
            remote.ok("P7=" + struct.pack("<Q", 2**64 - 14).hex())
            m53.require(remote.read(m53.A_DONE, 4) == m53.CALL_FROM_A
                        and m53.core_registers(remote)[7] == 2**64 - 14,
                        "debug-halt syscall operands differ")
            unknown = m53.kernel_stop(remote, UNKNOWN_SYSCALL)
            m53.require(unknown[0] == 2**64 - 14
                        and m53.current(remote) == a["tcb"],
                        "debug-halt syscall did not take unknown-syscall path")
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                saved_pc = int.from_bytes(remote.read(a["tcb"] + 0x110, 8), "little")
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            m53.require(saved_pc == m53.A_DONE,
                        "debug-halt fault did not originate at injected SVC")
            fault = m53.kernel_stop(remote, HANDLE_FAULT)
            m53.require(fault[0] == (1 << 39) + a["tcb"]
                        and m53.current(remote) == a["tcb"],
                        "debug-halt fault belongs to another task")
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                first = int.from_bytes(remote.read(FAULT_WORD_PA, 8), "little")
                second = int.from_bytes(remote.read(FAULT_WORD_PA + 8, 8), "little")
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            m53.require((first, second) == (2, 2**64 - 14),
                        "wrong unknown-syscall fault for debug halt")
            after_store = store_bytes(remote, snapshot["store_frame"])
            m53.require(after_store == before_store,
                        "debug-halt attempt changed service store")
            return dict(command=command, role="A", syscall=-14,
                        original_opcode=original.hex(),
                        injected_opcode=m53.CALL_FROM_A.hex(),
                        saved_pc=saved_pc, unknown_branch=UNKNOWN_SYSCALL,
                        fault_pc=HANDLE_FAULT, fault_words=[first, second],
                        store_before=before_store, store_after=after_store,
                        result="release kernel reported unknown syscall, not debug halt")
        finally:
            vm.kill()
