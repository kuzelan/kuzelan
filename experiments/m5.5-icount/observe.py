"""Observe one instruction-counted B0 call while A spins forever."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M50 = ROOT / "experiments/m5.0-layout"
M51 = ROOT / "experiments/m5.1-read"
sys.path[:0] = [str(M50), str(M51)]
from policy import Mismatch, require  # noqa: E402
from observe import (Remote, breakpoint, capture, core_registers,
                     current, installed, qemu_command)  # noqa: E402
from read_observe import REQUEST_TAG, RESPONSE_TAG, ROLES  # noqa: E402

START_THREADS = 0x220d88
A_SPIN = 0x200078
A_BACK_BRANCH = A_SPIN + 4
A_LOOP_BYTES = bytes.fromhex("df3f03d5ffffff17")
B_RETURN_BYTES = bytes.fromhex("c80c80d2")
B_SYSCALL = 0x2000a8
B_RETURN = 0x2000ac
B_DONE = 0x2000cc  # after B's reply and completion marker stores.
B_YIELD = 0x2000d0
B_AFTER_YIELD = 0x2000d4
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


def timer_bracket(before_issue, after_yield, frequency):
    require(frequency == EXPECTED_FREQ, "virtual counter frequency changed")
    require(0 <= before_issue < after_yield <= MAX_WORD,
            "nonpositive, wrapped or regressed timer bracket")
    delta = after_yield - before_issue
    require(delta <= DECLARED_LIMIT_TICKS,
            "B reply exceeded declared conservative timer bound")
    return dict(before_issue_ticks=before_issue,
                after_yield_ticks=after_yield,
                upper_bound_ticks=delta,
                declared_limit_ticks=DECLARED_LIMIT_TICKS,
                within_declared_limit=True)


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


def finish(remote, snapshot, issue, timing):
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
            and b[8:14] == (2, 1, RESPONSE_TAG, 2, 22, 2),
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
    require(all(b[i] == MAX_WORD for i in range(14, 16)),
            "unexpected B trace write")
    require(timing["instruction_delta"] > 0, "missing instruction interval")
    require(PERIOD_TICKS * 100 == EXPECTED_FREQ,
            "counter frequency and configured period disagree")
    bound = timer_bracket(issue["a_budget"]["kernel_time"],
                          budget["kernel_time"], timing["counter_frequency"])
    return dict(a_trace=list(a), b_trace=list(b), service_trace=rows,
                service_trace_count=count, store_prefix_sha256=store_hash,
                a_budget=budget, icount=timing,
                kernel_time_after_yield_and_interrupt=budget["kernel_time"],
                timer_bracket=bound,
                timer_frequency=EXPECTED_FREQ,
                virtual_time_bound_verified=True,
                issue=issue)


def check_instruction_attribution(samples):
    require({role for role, item in samples.items()
             if item["a_back_branch"] == A_LOOP_BYTES[4:].hex()} == {"A"},
            "A back-branch opcode is missing or shared at its virtual address")
    require({role for role, item in samples.items()
             if item["b_return"] == B_RETURN_BYTES.hex()} == {"B"},
            "B return marker opcode is missing or shared at its virtual address")


def require_competing_execution(timing):
    require(timing["a_back_branches_during_call"] > 0,
            "no A spin instruction strictly inside B's call")


def instruction_attribution(remote, snapshot):
    samples = {}
    for role, child in snapshot["children"].items():
        page = child["space"][A_BACK_BRANCH & ~0xfff]
        require(page["rights"] == ["read", "execute"]
                and B_RETURN & ~0xfff == A_BACK_BRANCH & ~0xfff,
                f"{role}: expected one read-execute page for attribution")
        samples[role] = dict(
            page_pa=page["pa"],
            a_back_branch=physical(remote, page["pa"] + (A_BACK_BRANCH & 0xfff), 4).hex(),
            b_return=physical(remote, page["pa"] + (B_RETURN & 0xfff), 4).hex())
    require(words(remote, snapshot["initialiser"] + 0x340, 1,
                  physical_address=True)[0] & THREAD_STATE_MASK == 0,
            "initialiser was still active at B issue")
    check_instruction_attribution(samples)
    return samples


def plugin_events(path, before):
    raw = Path(path).read_text().splitlines()[before:]
    events = []
    for line in raw:
        parts = line.split(",")
        require(len(parts) >= 2 and parts[0] in ("event", "idle") and parts[1] == "0",
                f"unexpected plugin record: {line}")
        if parts[0] == "idle":
            require(len(parts) == 3, "malformed idle record")
            events.append(dict(kind="idle", count=int(parts[2])))
        else:
            require(len(parts) == 13 and parts[12] in ("0", "1"),
                    "malformed instruction event")
            events.append(dict(kind="event", pc=int(parts[2], 16),
                               count=int(parts[3]),
                               regs=tuple(int(p, 16) for p in parts[4:9]),
                               marker=int(parts[9], 16),
                               frequency=int(parts[10], 16),
                               a_back_branches=int(parts[11]),
                               b_return_marker=parts[12] == "1"))
    issues = [i for i, e in enumerate(events)
              if e["kind"] == "event" and e["pc"] == B_SYSCALL
              and e["regs"] == (75, REQUEST_TAG, 1, 0, MAX_WORD)]
    returns = [i for i, e in enumerate(events)
               if e["kind"] == "event" and e["pc"] == B_RETURN
               and e["b_return_marker"]
               and e["regs"][1:4] == (RESPONSE_TAG, 2, 22)]
    dones = [i for i, e in enumerate(events)
             if e["kind"] == "event" and e["pc"] == B_DONE
             and e["regs"][1:4] == (RESPONSE_TAG, 2, 22)]
    yields = [i for i, e in enumerate(events)
              if e["kind"] == "event" and e["pc"] == B_YIELD
              and e["regs"][4] == MAX_WORD - 10 and e["marker"] == 2]
    after_yields = [i for i, e in enumerate(events)
                    if e["kind"] == "event" and e["pc"] == B_AFTER_YIELD
                    and e["marker"] == 2]
    require(len(issues) == len(returns) == len(dones) == len(yields)
            == len(after_yields) == 1
            and issues[0] < returns[0] < dones[0] < yields[0] < after_yields[0]
            and not any(e["kind"] == "idle" for e in events[issues[0]:returns[0] + 1]),
            f"missing, duplicate, out-of-order or idle B event: {events}")
    frequencies = {e["frequency"] for e in events if e["kind"] == "event"}
    require(frequencies == {EXPECTED_FREQ},
            f"QEMU virtual counter frequency differs: {frequencies}")
    instruction_events = [event for event in events if event["kind"] == "event"]
    for earlier, later in zip(instruction_events, instruction_events[1:]):
        elapsed = later["count"] - earlier["count"]
        a_branches = later["a_back_branches"] - earlier["a_back_branches"]
        require(0 <= a_branches < elapsed,
                "regressed or impossible A-spin instruction count")
    issue_event, receipt_event = events[issues[0]], events[returns[0]]
    delta = receipt_event["count"] - issue_event["count"]
    require(delta > 0 and issue_event["a_back_branches"] > 0,
            "missing instruction interval or pre-issue A spin sample")
    a_branches = receipt_event["a_back_branches"] - issue_event["a_back_branches"]
    return dict(events=events, issue_index=issues[0], return_index=returns[0],
                done_index=dones[0], yield_index=yields[0],
                after_yield_index=after_yields[0], instruction_delta=delta,
                a_back_branches_during_call=a_branches,
                competing_execution_observed=a_branches > 0,
                counter_frequency=EXPECTED_FREQ, shift=0, idle_events=0)


def trial(directory, qemu_sha, baseline, plugin, *, issue_pause_seconds=0):
    directory = Path(directory)
    log = directory / f"icount-pause-{issue_pause_seconds}.log"
    command = qemu_command(qemu_sha) + [
        "-icount", "shift=0,align=off,sleep=off", "-plugin",
        f"{plugin},out={log},a_back_branch={A_BACK_BRANCH:x},"
        f"issue={B_SYSCALL:x},return={B_RETURN:x},"
        f"done={B_DONE:x},yield={B_YIELD:x},after_yield={B_AFTER_YIELD:x}"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 60
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            snapshot = installed(remote, priorities={"A": 2, "B": 1,
                                                     "service": 3})
            require(snapshot == baseline, "icount-trial authority differs")
            active = {A_SPIN, B_SYSCALL}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            spin_seen = False
            raw = []
            for _ in range(MAX_PRE_ISSUE_STOPS):
                remote.stop("c")
                regs = core_registers(remote)
                pc = regs[32]
                require(pc in active and regs[33] & 31 == 0,
                        "unexpected pre-issue stop")
                role, tcb = role_at(remote, snapshot["children"])
                raw.append(dict(role=role, pc=pc, tcb=tcb))
                remote.ok(f"z1,{pc:x},4")
                if role == "A" and pc == A_SPIN:
                    require(not spin_seen, "duplicate A spin entry")
                    require(remote.read(A_SPIN, 8) == A_LOOP_BYTES,
                            "A spin is not the pinned ISB/back-branch loop")
                    spin_seen = True
                    active.remove(A_SPIN)
                elif role == "B" and pc == B_SYSCALL:
                    require(spin_seen, "B measured issue before A spin entry")
                    require(regs[:8] == (75, REQUEST_TAG, 1, 0, 0, 0, 0, MAX_WORD),
                            "B measured syscall registers differ")
                    require(remote.read(B_SYSCALL - 4, 12)
                            == bytes.fromhex("a80a80d2010000d4c80c80d2"),
                            "B issue/receipt instructions changed")
                    require(remote.read(B_YIELD, 8)
                            == bytes.fromhex("010000d4481500f9"),
                            "B Yield and post-Yield instructions changed")
                    issue = pre_issue(remote, snapshot, raw)
                    issue.update(registers=list(regs[:8]), pc=pc, tcb=tcb,
                                 instruction_attribution=instruction_attribution(
                                     remote, snapshot))
                    if issue_pause_seconds:
                        time.sleep(issue_pause_seconds)
                    before = len(log.read_text().splitlines())
                    response = {}
                    def continue_guest():
                        try:
                            response["stop"] = remote.packet("c")
                        except Exception as exc:
                            response["error"] = repr(exc)
                    worker = threading.Thread(target=continue_guest, daemon=True)
                    worker.start()
                    deadline = time.monotonic() + 40
                    while time.monotonic() < deadline:
                        rows = log.read_text().splitlines()[before:]
                        after_yield_seen = any(
                            len(p) == 13 and p[0] == "event" and
                            int(p[2], 16) == B_AFTER_YIELD and
                            tuple(int(p[i], 16) for i in (4, 5, 6, 7, 8))
                            == (0, RESPONSE_TAG, 2, 22, MAX_WORD - 10)
                            for p in (row.split(",") for row in rows))
                        if after_yield_seen or "stop" in response or "error" in response:
                            break
                        require(vm.poll() is None, "QEMU exited before B receipt")
                        time.sleep(0.005)
                    require(not response, f"debugger stopped before host interrupt: {response}")
                    require(after_yield_seen, "B post-Yield plugin event missing")
                    (directory / f"icount-pause-{issue_pause_seconds}-poll.json").write_text(
                        json.dumps(dict(log_prefix_lines=before, last_rows=rows[-5:]),
                                   indent=2) + "\n")
                    client.sendall(b"\x03")
                    worker.join(5)
                    require(not worker.is_alive() and "error" not in response
                            and response.get("stop", b"").startswith((b"T02", b"S02",
                                                                      b"T05", b"S05")),
                            f"post-receipt debugger interrupt failed: {response}")
                    timing = plugin_events(log, before)
                    result = finish(remote, snapshot, issue, timing)
                    result.update(command=command, plugin_sha256=sha(plugin),
                                  post_issue_interrupt_pc=core_registers(remote)[32],
                                  post_issue_stop_after_yield=True,
                                  in_call_debugger_stops=0,
                                  issue_pause_seconds=issue_pause_seconds)
                    return result
                remote.stop("s")
                if pc in active:
                    remote.ok(f"Z1,{pc:x},4")
            raise Mismatch(f"measured B issue missing; pre-issue stops={raw[-12:]}")
        finally:
            vm.kill()


def observe(evidence, built, plugin):
    evidence = Path(evidence)
    require(built["timer_frequency"] == EXPECTED_FREQ,
            "pinned timer frequency changed")
    require(Path(plugin).is_file(), "missing compiled QEMU plugin")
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
    try:
        capture(evidence / "stress_mapped", qemu_sha,
                {"A": 2, "B": 1, "service": 3}, ROLES)
    except Mismatch as exc:
        require("forbidden installed store frame alias" in str(exc),
                f"stress store-alias control failed for another reason: {exc}")
        stress_mapped_rejection = str(exc)
    else:
        raise Mismatch("stress store-alias image accepted")
    clean = capture(evidence / "clean", qemu_sha,
                    {"A": 2, "B": 1, "service": 3}, ROLES)
    restored = capture(evidence / "restored", qemu_sha,
                       {"A": 2, "B": 1, "service": 3}, ROLES)
    require(clean["installed"] == restored["installed"],
            "restored installed authority differs")
    stress_capture = capture(evidence / "stress", qemu_sha,
                             {"A": 2, "B": 1, "service": 3}, ROLES)
    stress_restored_capture = capture(evidence / "stress_restored", qemu_sha,
                                      {"A": 2, "B": 1, "service": 3}, ROLES)
    require(stress_capture["installed"] == stress_restored_capture["installed"],
            "stress restored installed authority differs")
    require(stress_capture["installed"] == clean["installed"],
            "stress installed authority differs from clean")
    baseline = clean["installed"]
    first = trial(evidence / "clean", qemu_sha, baseline, plugin)
    second = trial(evidence / "restored", qemu_sha, baseline, plugin)
    paused = trial(evidence / "clean", qemu_sha, baseline, plugin,
                   issue_pause_seconds=1)
    require(first["b_trace"][:14] == second["b_trace"][:14]
            and first["service_trace"] == second["service_trace"],
            "restored B reply or service history differs")
    stress = trial(evidence / "stress", qemu_sha, baseline, plugin)
    stress_restored = trial(evidence / "stress_restored", qemu_sha, baseline, plugin)
    require_competing_execution(stress["icount"])
    require_competing_execution(stress_restored["icount"])
    require(stress["b_trace"][:14] == first["b_trace"][:14]
            == stress_restored["b_trace"][:14]
            and Counter(stress["service_trace"]) == Counter(first["service_trace"])
            == Counter(stress_restored["service_trace"]),
            "stress restored B reply or service history differs")
    return dict(build_sha256=sha(evidence / "build.json"),
                mapped_rejection=mapped_rejection,
                stress_mapped_rejection=stress_mapped_rejection,
                installed=baseline, clean=first, restored=second,
                pause_control=paused, stress=stress,
                stress_restored=stress_restored,
                baseline_competing_execution_observed=any(
                    run["icount"]["competing_execution_observed"]
                    for run in (first, second, paused)),
                stress_competing_execution_verified=True,
                virtual_time_bound_verified=True,
                status="LOCAL M5.5 TIMER BRACKETS AND STRESS SCHEDULING OBSERVED")
