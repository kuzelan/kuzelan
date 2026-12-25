"""Observe one uninterrupted guest-timed B0 call while A spins forever."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M50 = ROOT / "experiments/m5.0-layout"
M51 = ROOT / "experiments/m5.1-read"
sys.path[:0] = [str(M50), str(M51)]
from policy import Mismatch, require  # noqa: E402
from observe import (Remote, Walker, breakpoint, capture, core_registers,
                     current, installed, qemu_command)  # noqa: E402
from read_observe import REQUEST_TAG, RESPONSE_TAG, ROLES  # noqa: E402

START_THREADS = 0x220d88
A_SPIN = 0x200078
B_TIMESTAMP_ISSUE = 0x2000b4
B_SYSCALL = 0x2000bc
B_TIMESTAMP_RECEIPT = 0x2000c0
B_DONE = 0x2000f0  # after B's timestamp, reply and completion marker stores.
MONITOR_FAULT = 0x200010
TIME_PA = 0x60027280
SC_HEAD = 0x48
SC_TAIL = 0x50
SC_REFILLS = 0x60
THREAD_STATE_MASK = 0xF
THREAD_STATE_RUNNING = 1
EXPECTED_FREQ = 62_500_000
PERIOD_TICKS = 625_000
DECLARED_LIMIT_TICKS = 8 * PERIOD_TICKS
MAX_PRE_ISSUE_STOPS = 64
STORE_HASH = "d04d6e325ccc4b475b34590077f36d5ff1e9083d4e82d9b9285666fb840f6bab"
MAX_WORD = 2**64 - 1


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def physical(remote, address, size):
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        return remote.read(address, size)
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def words(remote, address, count, *, physical_address=False):
    data = (physical(remote, address, count * 8) if physical_address
            else remote.read(address, count * 8))
    return struct.unpack(f"<{count}Q", data)


def a_budget(remote, a):
    sc = a["sched_context"]
    head, tail = (int.from_bytes(physical(remote, sc + offset, 8), "little")
                  for offset in (SC_HEAD, SC_TAIL))
    require(head < 64 and tail < 64, "A refill index invalid")
    due, amount = words(remote, sc + SC_REFILLS + head * 16, 2,
                        physical_address=True)
    state = words(remote, a["tcb"] + 0x340, 1, physical_address=True)[0]
    return dict(kernel_time=words(remote, TIME_PA, 1, physical_address=True)[0],
                state=state, head=head, tail=tail, refill_due=due,
                refill_amount=amount)


def role_at(remote, children):
    tcb = current(remote)
    role = next((name for name, child in children.items() if child["tcb"] == tcb), None)
    require(role is not None, "unknown task at continuous-trial stop")
    return role, tcb


def pre_issue(remote, snapshot, raw):
    children = snapshot["children"]
    a_frame = children["A"]["space"][0x201000]["pa"]
    b_frame = children["B"]["space"][0x201000]["pa"]
    a = words(remote, a_frame + 8, 16, physical_address=True)
    b = words(remote, b_frame + 8, 16, physical_address=True)
    require(a[:5] == (2, 0, RESPONSE_TAG, 2, 11)
            and a[8] == 1 and all(a[i] == MAX_WORD for i in range(9, 16)),
            "A did not return A0 and enter the continuous spin")
    require(b[:5] == (2, 1, RESPONSE_TAG, 2, 22)
            and b[8:10] == (1, 1),
            "B warmup or measured issue marker missing")
    budget = a_budget(remote, children["A"])
    require(budget["state"] & THREAD_STATE_MASK == THREAD_STATE_RUNNING,
            "A was not runnable at measured B issue")
    require(budget["refill_due"] > budget["kernel_time"]
            and budget["refill_amount"] > 0,
            "A budget not depleted with a pending refill at measured B issue")
    return dict(a_budget=budget, a_trace=list(a), b_trace=list(b),
                pre_issue_stops=raw)


def finish(remote, snapshot, issue):
    children = snapshot["children"]
    frames = {role: children[role]["space"][0x201000]["pa"]
              for role in ("A", "B", "service")}
    require(len(set(frames.values())) == 3
            and snapshot["store_frame"] not in frames.values(),
            "trace or store frame alias")
    a = words(remote, frames["A"] + 8, 16, physical_address=True)
    b = words(remote, frames["B"] + 8, 16, physical_address=True)
    count = words(remote, frames["service"] + 0x488, 1,
                  physical_address=True)[0]
    service = words(remote, frames["service"] + 8, 24,
                    physical_address=True)
    store_hash = sha256(physical(remote, snapshot["store_frame"], 48)).hexdigest()
    budget = a_budget(remote, children["A"])
    require(a[:5] == (2, 0, RESPONSE_TAG, 2, 11)
            and a[8] == 1 and all(a[i] == MAX_WORD for i in range(9, 16)),
            "A spin marker or A0 result changed before B receipt")
    require(b[:5] == (2, 1, RESPONSE_TAG, 2, 22)
            and b[8:13] == (2, 1, RESPONSE_TAG, 2, 22),
            "B measured reply buffer missing or wrong")
    require(budget["state"] & THREAD_STATE_MASK == THREAD_STATE_RUNNING,
            "A stopped being runnable before B receipt")
    require(count == 3 and store_hash == STORE_HASH,
            "service trace count or store bytes changed")
    rows = [tuple(service[i:i + 8]) for i in (0, 8, 16)]
    a0 = (3, REQUEST_TAG, 0, 0, 0, 1, 2, 11)
    b0 = (4, REQUEST_TAG, 1, 1, 1, 1, 2, 22)
    require(Counter(rows) == Counter((a0, b0, b0)),
            "service badge, grant or read result differs")
    issue_ticks, receipt_ticks = b[13:15]
    frequency = EXPECTED_FREQ  # From the pinned virtual-timer configuration.
    require(b[15] == MAX_WORD, "unexpected B trace write")
    require(0 < receipt_ticks - issue_ticks <= DECLARED_LIMIT_TICKS,
            "guest CNTVCT_EL0 issue-to-receipt bound exceeded or counter regressed")
    require(PERIOD_TICKS * 100 == frequency,
            "guest counter frequency and configured period disagree")
    return dict(a_trace=list(a), b_trace=list(b), service_trace=rows,
                service_trace_count=count, store_prefix_sha256=store_hash,
                a_budget=budget, guest_issue_ticks=issue_ticks,
                guest_receipt_ticks=receipt_ticks,
                guest_delta_ticks=receipt_ticks - issue_ticks,
                guest_counter_frequency=frequency,
                declared_limit_ticks=DECLARED_LIMIT_TICKS,
                kernel_time_at_stop=budget["kernel_time"],
                issue=issue)


def trial(directory, qemu_sha, baseline, *, access_only=False):
    directory = Path(directory)
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 45
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            snapshot = installed(remote, priorities={"A": 2, "B": 1,
                                                     "service": 3})
            require(snapshot == baseline, "continuous-trial authority differs")
            active = {A_SPIN, B_TIMESTAMP_ISSUE}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            spin_seen = False
            raw = []
            (directory / "trial_stage.json").write_text(json.dumps(
                dict(stage="waiting_pre_issue", raw=[]), indent=2) + "\n")
            for _ in range(MAX_PRE_ISSUE_STOPS):
                remote.stop("c")
                regs = core_registers(remote)
                pc = regs[32]
                require(pc in active and regs[33] & 31 == 0,
                        "unexpected pre-issue stop")
                role, tcb = role_at(remote, snapshot["children"])
                raw.append(dict(role=role, pc=pc, tcb=tcb))
                (directory / "trial_stage.json").write_text(json.dumps(
                    dict(stage="pre_issue_stop", raw=raw), indent=2) + "\n")
                remote.ok(f"z1,{pc:x},4")
                if role == "A" and pc == A_SPIN:
                    require(not spin_seen, "duplicate A spin entry")
                    require(remote.read(A_SPIN, 8)
                            == b"\xdf\x3f\x03\xd5\xff\xff\xff\x17",
                            "A spin is not the pinned ISB/back-branch loop")
                    spin_seen = True
                    active.remove(A_SPIN)
                elif role == "B" and pc == B_TIMESTAMP_ISSUE:
                    require(spin_seen, "B measured issue before A spin entry")
                    require(regs[:8] == (75, REQUEST_TAG, 1, 0, 0, 0, 0, MAX_WORD),
                            "B measured syscall registers differ")
                    require(remote.read(B_TIMESTAMP_ISSUE, 4)
                            == b"\x48\xe0\x3b\xd5"
                            and remote.read(B_SYSCALL, 4) == b"\x01\x00\x00\xd4"
                            and remote.read(B_TIMESTAMP_RECEIPT, 4)
                            == b"\x48\xe0\x3b\xd5",
                            "guest timer/SVC instruction sequence changed")
                    issue = pre_issue(remote, snapshot, raw)
                    issue["registers"] = list(regs[:8])
                    issue["pc"] = pc
                    issue["tcb"] = tcb
                    (directory / "trial_stage.json").write_text(json.dumps(
                        dict(stage="measured_issue", issue=issue), indent=2) + "\n")
                    if access_only:
                        remote.stop("s")
                        step_regs = core_registers(remote)
                        step_role, _ = role_at(remote, snapshot["children"])
                        accessible = (step_regs[32] == B_TIMESTAMP_ISSUE + 4
                                      and step_regs[33] & 31 == 0
                                      and step_role == "B")
                        return dict(command=command, issue=issue,
                                    access_step=dict(pc=step_regs[32],
                                                     pstate=step_regs[33],
                                                     role=step_role, x8=step_regs[8]),
                                    accessible=accessible,
                                    status=("EL0 CNTVCT ACCESS OBSERVED" if accessible
                                            else "EL0 CNTVCT ACCESS NOT ESTABLISHED"))
                    # Only the B post-receipt completion PC and fault callback
                    # are armed after this point. One continue must reach B.
                    remote.ok(f"Z1,{B_DONE:x},4")
                    remote.ok(f"Z1,{MONITOR_FAULT:x},4")
                    remote.stop("c")
                    done = core_registers(remote)
                    stopped_role, stopped_tcb = role_at(remote, snapshot["children"])
                    (directory / "trial_stage.json").write_text(json.dumps(
                        dict(stage="post_issue_stop", role=stopped_role,
                             pc=done[32], tcb=stopped_tcb), indent=2) + "\n")
                    if stopped_role == "monitor" and done[32] == MONITOR_FAULT:
                        b_saved_pc = words(remote, snapshot["children"]["B"]["tcb"] + 256,
                                           1, physical_address=True)[0]
                        raise Mismatch(f"monitor fault before B receipt; B saved PC {b_saved_pc:#x}")
                    require(done[32] == B_DONE and stopped_role == "B"
                            and stopped_tcb == tcb and done[33] & 31 == 0,
                            f"intervening debugger stop before B completion: "
                            f"role={stopped_role} pc={done[32]:#x}")
                    result = finish(remote, snapshot, issue)
                    result.update(command=command, post_issue_stops=1,
                                  post_issue_stop_pc=B_DONE,
                                  post_issue_stop_role="B")
                    return result
                # False matches of shared VAs before the measured interval
                # are allowed, but every stop and step is recorded.
                remote.stop("s")
                if pc in active:
                    remote.ok(f"Z1,{pc:x},4")
            raise Mismatch(f"measured B issue missing; pre-issue stops={raw[-12:]}")
        finally:
            vm.kill()


def observe(evidence, built):
    evidence = Path(evidence)
    require(built["timer_frequency"] == EXPECTED_FREQ,
            "pinned timer frequency changed")
    qemu_sha = built["qemu_sha256"]
    try:
        capture(evidence / "mapped", qemu_sha,
                {"A": 2, "B": 1, "service": 3}, ROLES)
    except Mismatch as exc:
        require("forbidden installed store frame alias" in str(exc),
                f"store-alias control failed for another reason: {exc}")
        mapped_rejection = str(exc)
    else:
        raise Mismatch("store-alias image accepted")
    clean = capture(evidence / "clean", qemu_sha,
                    {"A": 2, "B": 1, "service": 3}, ROLES)
    restored = capture(evidence / "restored", qemu_sha,
                       {"A": 2, "B": 1, "service": 3}, ROLES)
    require(clean["installed"] == restored["installed"],
            "restored installed authority differs")
    baseline = clean["installed"]
    first = trial(evidence / "clean", qemu_sha, baseline)
    second = trial(evidence / "restored", qemu_sha, baseline)
    require(first["b_trace"][:13] == second["b_trace"][:13]
            and first["service_trace"] == second["service_trace"],
            "restored B reply or service history differs")
    return dict(build_sha256=sha(evidence / "build.json"),
                mapped_rejection=mapped_rejection,
                installed=baseline, clean=first, restored=second,
                status="LOCAL GUEST-TIMED CONTINUOUS-SPIN OBSERVATION; "
                       "M5.5 ACCEPTANCE OPEN")


def probe_access(evidence, built):
    evidence = Path(evidence)
    require(built["timer_frequency"] == EXPECTED_FREQ,
            "pinned timer frequency changed")
    qemu_sha = built["qemu_sha256"]
    try:
        capture(evidence / "mapped", qemu_sha,
                {"A": 2, "B": 1, "service": 3}, ROLES)
    except Mismatch as exc:
        require("forbidden installed store frame alias" in str(exc),
                f"store-alias control failed for another reason: {exc}")
        mapped_rejection = str(exc)
    else:
        raise Mismatch("store-alias image accepted")
    clean = capture(evidence / "clean", qemu_sha,
                    {"A": 2, "B": 1, "service": 3}, ROLES)
    restored = capture(evidence / "restored", qemu_sha,
                       {"A": 2, "B": 1, "service": 3}, ROLES)
    require(clean["installed"] == restored["installed"],
            "restored installed authority differs")
    result = trial(evidence / "clean", qemu_sha, clean["installed"],
                   access_only=True)
    result["mapped_rejection"] = mapped_rejection
    result["clean_restored_installed_equal"] = True
    return result
