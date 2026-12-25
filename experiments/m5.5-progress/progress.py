"""Observe B0 while the pinned M5.1 A task exhausts its scheduling budget."""

from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M50 = HERE.parent / "m5.0-layout"
M51 = HERE.parent / "m5.1-read"
sys.path.insert(0, str(M50))
sys.path.insert(0, str(M51))
from policy import Mismatch, require  # noqa: E402
from observe import PPTR_BASE, Remote, Walker, breakpoint, core_registers, current, installed, qemu_command  # noqa: E402
from read_observe import REQUEST_TAG, RESPONSE_TAG, ROLES  # noqa: E402

TIME_PA = 0x60027280  # ksCurTime in the pinned restricted kernel ELF.
SC_HEAD = 0x48
SC_TAIL = 0x50
SC_REFILLS = 0x60
A_RETURN_0 = 0x200044
A_SPIN = 0x200078
A_ISSUE_2 = 0x2000bc  # Instruction immediately before A2 svc.
A_RETURN_2 = 0x2000c4
B_WARMUP_RETURN = 0x200044
B_ISSUE = 0x2000a4  # Instruction immediately before second B0 svc.
B_RETURN = 0x2000ac
SERVICE_CALL = 0x200054
START_THREADS = 0x220d88
TRACE_VA = 0x201008
PERIOD_TICKS = 625000
MAX_STOPS_AFTER_B_ISSUE = 16
BOUNDED_TICKS = 8 * PERIOD_TICKS  # Empirical follow-up declared after two-period failure.
BOUNDED_STOPS = 64
THREAD_STATE_MASK = 0xF  # Pinned kernel thread_state_get_tsType, word 0 low nibble.
THREAD_STATE_RUNNING = 1  # ThreadState_Inactive=0, ThreadState_Running=1.


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def validate(events):
    """Retained strict control, including B before A2 and no A preemption."""
    required = ("A0_return", "A_spin", "B_issue", "B_service", "B_return", "A2_issue", "A2_return")
    require(all(name in events for name in required), "missing progress sample")
    require(list(events).index("B_return") < list(events).index("A2_issue"),
            "A2 issued before B0 receipt")
    require(events["B_issue"]["a_refill_due"] > events["B_issue"]["time_ticks"]
            and events["B_issue"]["a_refill_amount"] > 0,
            "A budget not depleted with pending refill")
    require(events["B_issue"]["a_state"] & THREAD_STATE_MASK == THREAD_STATE_RUNNING,
            "A TCB not Running at B issue")
    require(events["B_issue"]["a2_marker"] == 2**64 - 1,
            "A2 request started before B0 issue")
    require(events["B_issue"]["issue_registers"] == [75, REQUEST_TAG, 1],
            "wrong B0 issue registers")
    require(events["B_service"]["channel"] == 4
            and events["B_service"]["request"] == [REQUEST_TAG, 1]
            and events["B_service"]["reply_to_B"],
            "B0 service ingress or reply binding differs")
    require(events["B_return"]["reply"] == [RESPONSE_TAG, 2, 22],
            "B0 receipt missing or wrong")
    require(events["B_return"]["stops_from_issue"] <= MAX_STOPS_AFTER_B_ISSUE,
            "B0 scheduling stop bound exceeded")
    times = [events[name]["time_ticks"] for name in required]
    require(times == sorted(times), "kernel virtual time regressed")
    delta = events["B_return"]["time_ticks"] - events["B_issue"]["time_ticks"]
    require(0 <= delta <= PERIOD_TICKS, "B0 virtual-time bound exceeded")
    require(events["A2_return"]["reply"] == [RESPONSE_TAG, 1, 0],
            "A2 clean continuation missing")
    return delta


def validate_bounded(events):
    """The declared threshold for one instrument-coupled regression trace."""
    required = ("A0_return", "A_spin", "B_warmup_return", "B_issue", "B_service",
                "B_return", "A2_issue", "A2_return")
    require(all(name in events for name in required), "missing bounded-progress sample")
    issue = events["B_issue"]
    require(issue["a_refill_due"] > issue["time_ticks"]
            and issue["a_refill_amount"] > 0,
            "A budget not depleted with pending refill")
    require(issue["a_state"] & THREAD_STATE_MASK == THREAD_STATE_RUNNING,
            "A TCB not Running at B issue")
    require(issue["a2_marker"] in (2**64 - 1, 1),
            "A2 completed or invalid before B0 issue")
    require(issue["issue_registers"] == [75, REQUEST_TAG, 1],
            "wrong measured B0 issue registers")
    service = events["B_service"]
    require(service["channel"] == 4 and service["request"] == [REQUEST_TAG, 1]
            and service["reply_to_B"], "B0 service ingress or reply binding differs")
    receipt = events["B_return"]
    require(receipt["reply"] == [RESPONSE_TAG, 2, 22],
            "B0 receipt missing or wrong")
    require(receipt["stops_from_issue"] <= BOUNDED_STOPS,
            "B0 bounded scheduling stop count exceeded")
    require(all(events[a]["time_ticks"] <= events[b]["time_ticks"] for a, b in
                (("A0_return", "A_spin"), ("A_spin", "B_issue"),
                 ("B_issue", "B_service"), ("B_service", "B_return"),
                 ("A2_issue", "A2_return"))),
            "bounded kernel-time samples regressed")
    delta = receipt["time_ticks"] - issue["time_ticks"]
    require(0 <= delta <= BOUNDED_TICKS,
            f"B0 sampled kernel-time bound exceeded: delta={delta}, "
            f"issue={issue['time_ticks']}, receipt={receipt['time_ticks']}, "
            f"stops={receipt['stops_from_issue']}")
    require(events["A2_return"]["reply"] == [RESPONSE_TAG, 1, 0],
            "A2 clean continuation missing")
    return delta


def sampled_period_verdicts(delta):
    """Compare historical thresholds in the instrumented replay."""
    return {name: {"limit_ticks": periods * PERIOD_TICKS,
                   "threshold_met": delta <= periods * PERIOD_TICKS}
            for name, periods in (("one", 1), ("two", 2), ("eight", 8))}


def validate_b_issue_step(before, after):
    """The measured B call registers must survive the step to its SVC."""
    require(after[32] == B_ISSUE + 4, "B0 post-step PC not at syscall")
    require(after[:3] == before[:3] and after[7] == before[7],
            "B0 issue registers changed before syscall")


def physical(remote, address, size):
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        return remote.read(address, size)
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def sample(remote, a, a_frame):
    """Read kernel time, A state and active refill, plus A's second-call marker."""
    sc = a["sched_context"]
    head, tail = (int.from_bytes(physical(remote, sc + off, 8), "little")
                  for off in (SC_HEAD, SC_TAIL))
    require(head < 64 and tail < 64, "A scheduling-context refill index invalid")
    refill = physical(remote, sc + SC_REFILLS + head * 16, 16)
    return dict(time_ticks=int.from_bytes(physical(remote, TIME_PA, 8), "little"),
                a_state=int.from_bytes(physical(remote, a["tcb"] + 0x340, 8), "little"),
                a_refill_head=head, a_refill_tail=tail,
                a_refill_due=int.from_bytes(refill[:8], "little"),
                a_refill_amount=int.from_bytes(refill[8:], "little"),
                a2_marker=int.from_bytes(physical(remote, a_frame + 8 + 8 * 8, 8), "little"))


def trial(directory, qemu_sha, baseline):
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            snapshot = installed(remote, priorities={"A": 2, "B": 1, "service": 3})
            require(json.loads(json.dumps(snapshot)) == baseline,
                    "progress image installed authority differs")
            children = snapshot["children"]
            a_frame = children["A"]["space"][0x201000]["pa"]
            b_frame = children["B"]["space"][0x201000]["pa"]
            reply_pa = children["service"]["leaf"][4]["pa"]
            require(len({a_frame, b_frame, snapshot["store_frame"]}) == 3,
                    "progress trace/store alias")
            # Several callbacks and client instructions share virtual
            # addresses. The observed TCB distinguishes every stop.
            active = {A_RETURN_0, A_SPIN, A_ISSUE_2, A_RETURN_2,
                      B_WARMUP_RETURN, B_ISSUE, B_RETURN, SERVICE_CALL}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            events = {}
            raw = []
            stops_after_issue = 0
            a_stops_while_b_pending = 0
            for _ in range(128):
                remote.stop("c")
                regs = core_registers(remote)
                pc = regs[32]
                require(pc in active and regs[33] & 31 == 0,
                        "unexpected progress breakpoint")
                role_tcb = current(remote)
                role = next((r for r, c in children.items() if c["tcb"] == role_tcb), None)
                require(role is not None, "unknown task at progress breakpoint")
                at = sample(remote, children["A"], a_frame)
                raw.append(dict(role=role, pc=pc, **at))
                if "B_issue" in events and "B_return" not in events:
                    stops_after_issue += 1
                    require(stops_after_issue <= BOUNDED_STOPS,
                            f"B0 bounded scheduling stop count exceeded: "
                            f"prior={list(events)} "
                            f"stops={[(x['role'], hex(x['pc'])) for x in raw[-12:]]}")
                    if role == "A":
                        a_stops_while_b_pending += 1
                if role == "A" and pc == A_RETURN_0 and "A0_return" not in events:
                    require(regs[1:4] == (RESPONSE_TAG, 2, 11), "A0 clean reply missing")
                    events["A0_return"] = at
                elif role == "A" and pc == A_SPIN and "A_spin" not in events:
                    require("A0_return" in events, "A spin before A0 reply")
                    events["A_spin"] = at
                    active.remove(A_SPIN)
                elif role == "B" and pc == B_WARMUP_RETURN:
                    require(regs[1:4] == (RESPONSE_TAG, 2, 22),
                            "B warmup B0 receipt missing")
                    events["B_warmup_return"] = dict(at, reply=list(regs[1:4]))
                elif role == "B" and pc == B_ISSUE and "B_issue" not in events:
                    require("A_spin" in events,
                            f"B issue before A saturation: prior={list(events)} "
                            f"stops={[(x['role'], hex(x['pc'])) for x in raw[-12:]]} sample={at}")
                    require("B_warmup_return" in events, "B second call before warmup receipt")
                    require("A2_return" not in events, "A2 completed before measured B0 issue")
                    require(at["a_refill_due"] > at["time_ticks"]
                            and at["a_refill_amount"] > 0,
                            f"A budget not depleted with pending refill at B issue: {at}")
                    require(at["a_state"] & THREAD_STATE_MASK == THREAD_STATE_RUNNING,
                            f"A TCB not Running at B issue: {at}")
                    service_sc = children["service"]["sched_context"]
                    service_head = int.from_bytes(physical(remote, service_sc + SC_HEAD, 8), "little")
                    require(service_head < 64, "service refill index invalid")
                    service_refill = physical(remote, service_sc + SC_REFILLS + service_head * 16, 16)
                    at["service_refill_due"] = int.from_bytes(service_refill[:8], "little")
                    at["service_refill_amount"] = int.from_bytes(service_refill[8:], "little")
                    require(regs[7] == 2**64 - 1, "B0 syscall number register changed")
                    events["B_issue"] = dict(at, issue_registers=list(regs[:3]),
                                             pre_syscall_pc=pc, syscall_pc=pc + 4)
                elif role == "service" and pc == SERVICE_CALL and "B_issue" in events:
                    ipc = int.from_bytes(remote.read(0x201000, 8), "little")
                    require(ipc == 0xfffffff000, "service IPC pointer changed")
                    word = int.from_bytes(remote.read(ipc + 8, 8), "little")
                    link = Walker(lambda address, size: physical(remote, address, size)).words(reply_pa, 3)
                    if regs[0] == 4:
                        require("B_service" not in events, "duplicate B0 service ingress")
                        events["B_service"] = dict(at, channel=regs[0], request=[regs[1], word],
                                                   reply_object=list(link),
                                                   reply_to_B=link ==
                                                   (PPTR_BASE + children["B"]["tcb"], 0, 0))
                    else:
                        raw[-1]["other_service_channel"] = regs[0]
                elif role == "B" and pc == B_RETURN and "B_issue" in events:
                    events["B_return"] = dict(at, reply=list(regs[1:4]), stops_from_issue=stops_after_issue)
                elif role == "B" and pc == B_RETURN:
                    raise Mismatch(f"B0 returned before A saturation or B issue sample: "
                                   f"prior={list(events)} "
                                   f"stops={[(x['role'], hex(x['pc'])) for x in raw[-12:]]} "
                                   f"sample={at}")
                elif role == "A" and pc == A_ISSUE_2:
                    events["A2_issue"] = at
                elif role == "A" and pc == A_RETURN_2:
                    require("A2_issue" in events, "A2 return without issue")
                    events["A2_return"] = dict(at, reply=list(regs[1:4]))
                if all(name in events for name in
                       ("A0_return", "A_spin", "B_warmup_return", "B_issue", "B_service",
                        "B_return", "A2_issue", "A2_return")):
                    break
                remote.ok(f"z1,{pc:x},4")
                remote.stop("s")
                if role == "B" and pc == B_ISSUE and "B_issue" in events:
                    stepped = core_registers(remote)
                    validate_b_issue_step(regs, stepped)
                    events["B_issue"]["post_step_pc"] = stepped[32]
                    events["B_issue"]["post_step_registers"] = [*stepped[:3], stepped[7]]
                if pc in active:
                    remote.ok(f"Z1,{pc:x},4")
            else:
                raise Mismatch(f"missing bounded-progress sample: observed={list(events)}")
            try:
                delta = validate_bounded(events)
            except Mismatch as exc:
                (Path(directory) / "trial_failed.json").write_text(json.dumps(
                    dict(failure=str(exc), events=events, raw=raw,
                         a_stops_while_b_pending=a_stops_while_b_pending),
                    indent=2) + "\n")
                raise
            require(int.from_bytes(physical(remote, b_frame + 8 + 8 * 8, 8), "little") == 2,
                    "B0 second client buffer receipt missing")
            strict_failures = []
            if a_stops_while_b_pending:
                strict_failures.append("A ran before B0 receipt")
            if events["B_issue"]["a2_marker"] != 2**64 - 1:
                strict_failures.append("A2 request started before B0 issue")
            if list(events).index("A2_issue") < list(events).index("B_return"):
                strict_failures.append("A2 issued before B0 receipt")
            try:
                validate(events)
            except Mismatch as exc:
                if str(exc) not in strict_failures:
                    strict_failures.append(str(exc))
            require(strict_failures, "strict negative control unexpectedly passed")
            return dict(command=command, events=events, raw=raw,
                        a_stops_while_b_pending=a_stops_while_b_pending,
                        strict_failures=strict_failures,
                        sampled_period_verdicts=sampled_period_verdicts(delta),
                        b_issue_to_receipt_sampled_ticks=delta)
        finally:
            vm.kill()


def observe(evidence, build, m51_path):
    evidence = Path(evidence)
    from variant import verify_inputs
    verify_inputs(evidence, build, m51_path)
    from observe import capture
    qemu_sha = build["m40"]["qemu"]
    try:
        capture(evidence / "mapped", qemu_sha,
                {"A": 2, "B": 1, "service": 3}, ROLES)
    except Mismatch as exc:
        require("forbidden installed store frame alias" in str(exc),
                f"mapping control failed for another reason: {exc}")
        mapped_rejection = str(exc)
    else:
        raise Mismatch("mapping control accepted")
    clean_capture = capture(evidence / "clean", qemu_sha,
                            {"A": 2, "B": 1, "service": 3}, ROLES)
    restored_capture = capture(evidence / "restored", qemu_sha,
                               {"A": 2, "B": 1, "service": 3}, ROLES)
    require(clean_capture["installed"] == restored_capture["installed"],
            "restored installed authority differs")
    baseline = json.loads(json.dumps(clean_capture["installed"]))
    clean = trial(evidence / "clean", qemu_sha, baseline)
    restored = trial(evidence / "restored", qemu_sha, baseline)
    require(clean["events"]["B_return"]["reply"] == restored["events"]["B_return"]["reply"]
            and clean["events"]["A2_return"]["reply"] == restored["events"]["A2_return"]["reply"],
            "restored peer progress differs")
    verify_inputs(evidence, build, m51_path)
    return dict(build_sha256=sha(evidence / "build.json"),
                mapped_rejection=mapped_rejection,
                clean_installed=baseline, clean=clean, restored=restored,
                status="LOCAL M5.5 INSTRUMENT-COUPLED REGRESSION; ACCEPTANCE OPEN")
