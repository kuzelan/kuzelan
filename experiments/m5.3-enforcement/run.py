"""Check the exact M5.1 image's authority and CPU state across A0/B0/A2."""

import argparse
from collections import Counter
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M3 = ROOT / "experiments/m3-permissions"
M50 = ROOT / "experiments/m5.0-layout"
M51 = ROOT / "experiments/m5.1-read"
sys.path.insert(0, str(M3))
sys.path.insert(0, str(M50))
sys.path.insert(0, str(HERE))

from cpu_profile import read as read_cpu  # noqa: E402
from installed import Walker  # noqa: E402  pinned kernel CNode decoder
from observe import (Remote, breakpoint, core_registers, current, entry_authority, installed,
                     qemu_command)  # noqa: E402
from observer import kernel_stop  # noqa: E402
from policy import Mismatch, inspect, require  # noqa: E402
import trial_policy  # noqa: E402

# These values are the restricted source-kernel profile, checked at every
# observed switch. A new kernel or target needs a new independent profile.
EXPECTED = {
    "SCTLR_EL1": 0x30d51824, "CNTKCTL_EL1": 0, "CNTHCTL_EL2": 0,
    "HCR_EL2": 0xce38103b, "PMUSERENR_EL0": 0,
    "CNTP_CTL_EL0": 0, "CNTP_CVAL_EL0": 0,
}
PROTECTED = 0x200054
A_DONE = 0x2000ec
VM_FAULT = 0xffc0011cd4  # handleVMFault in pinned source-built kernel
VM_RECORD = 0xffc0011d7c  # store fault record then return
STORE = 0x40000000
READ_FROM_X12 = bytes.fromhex("8a0140f9")  # LDR X10,[X12]
WRITE_TO_X12 = bytes.fromhex("8a0100f9")  # STR X10,[X12]
CALL_FROM_A = bytes.fromhex("010000d4")  # SVC #0
OTHER_CPTR = 76  # empty A leaf slot beside A's protected-call CPtr 75
INVALID_CAP = 0xffc001eec8  # decodeInvocation's invalid-capability branch
LOOKUP_FAIL = 0xffc001f07c  # handleInvocation's failed CPtr lookup
ERROR_RETURN = 0xffc001f0a4  # handleInvocation's syscall-error branch
ERROR_TYPE = 0x60027198  # pinned kernel's current syscall-error type in physical memory
STOPS = (("service", PROTECTED), ("A", 0x200044),
         ("service", PROTECTED), ("B", 0x200044),
         ("service", PROTECTED), ("A", 0x2000c4), ("A", A_DONE))
SWITCH_ROLES = ("A", "B", "service", "monitor")
REQUEST_TAG = (0x4b5 << 12) | 1
RESPONSE_TAG = (0x4b6 << 12) | 2


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources():
    return {str(path.relative_to(ROOT)): sha(path) for path in
            (HERE / "run.py", HERE / "test_enforcement.py", M3 / "cpu_profile.py",
             M3 / "platform-v3.json", M3 / "trial_policy.py")}


def cases():
    """Offline trial catalogue. Listing a case is not a live denial result."""
    common = ("private", "write", "execute", "unmapped", "halt", "empty", "fp")
    restricted = ("store_read", "store_write", "signal", "other", "mint")
    return ((role, case) for role in ("A", "B", "service")
            for case in (*trial_policy.SYNDROMES, *common,
                         *(restricted if role != "service" else ())))


def fault(case):
    if case in trial_policy.SYNDROMES:
        return ((trial_policy.SYNDROMES[case] << 32) | 8, 0)
    # Exact local ESR and fault words from the pinned direct A trials.
    return {"store_read": ((0x93ca8005 << 32) | 6, 0x40000000),
            "store_write": ((0x93ca8045 << 32) | 6, 0x40000000)}[case]


def check_switches(trace):
    require(len(trace) == len(STOPS), "missing or excess switch stop")
    require(Counter((sample["role"], sample["pc"]) for sample in trace)
            == Counter(STOPS), "wrong role or PC at switch stops")
    require((trace[-1]["role"], trace[-1]["pc"]) == ("A", A_DONE),
            "A completion missing")
    for ordinal, sample in enumerate(trace):
        require(sample["cpu"] == EXPECTED,
                f"switch {ordinal}: unexpected processor authority")
        require(sample["installed_unchanged"] == dict.fromkeys(SWITCH_ROLES, True),
                f"switch {ordinal}: incomplete or changed installed authority")


def check_tcb_slots(slots, role):
    expected = {0, 1, 2} if role == "monitor" else {0, 1, 2, 3}
    require(set(slots) == expected,
            f"{role}: installed TCB slot set changed (including timeout handler slot 4)")


def sampled_authority(remote, snapshot):
    """Re-read every role and reject extra TCB caps at a halted guest stop."""
    checked = {role: entry_authority(remote, snapshot, role) for role in SWITCH_ROLES}
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        walker = Walker(remote.read)
        for role in SWITCH_ROLES:
            child = snapshot["children"][role]
            check_tcb_slots(walker.slots(child["tcb"] - 1024, 5), role)
    finally:
        remote.ok("Qqemu.PhyMemMode:0")
    return checked


def check_intended(snapshot):
    """Independently compare decoded installed user caps and mappings to policy.

    This accepts physical object identities only through their relationships.
    The kernel walker supplies the identities; this checker does not decode it.
    """
    children = snapshot["children"]
    require(set(children) == {"A", "B", "service", "monitor"},
            "installed role set differs")
    endpoint = snapshot["endpoint"]
    store = snapshot["store_frame"]
    frames = []
    roots = []
    for role, child in children.items():
        leaf = {int(slot): cap for slot, cap in child["leaf"].items()}
        is_monitor = role == "monitor"
        expected_slots = ({1, 2, 10, 11, 12} if is_monitor else
                          {1, 3, 4} if role == "service" else {1, 3, 4, 75})
        require(set(leaf) == expected_slots, f"{role}: surplus or missing installed slot")
        roots.append(child["root"]["pa"])
        if not is_monitor:
            roots.append(child["leaf_root"]["pa"])
            require(child["fpu_disabled"] is True and child["priority"] ==
                    {"A": 2, "B": 1, "service": 3}[role]
                    and child["period_ticks"] == 625000
                    and child["budget_ticks"] == 62500,
                    f"{role}: processor or scheduling authority differs")
            require(leaf[3] == child["vspace"]
                    and leaf[4]["type"] == "reply" and leaf[4]["rights"] == [],
                    f"{role}: VSpace or reply binding differs")
            require(child["fault_cap"] ==
                    {"type": "endpoint", "pa": children["monitor"]["leaf"]["1"]["pa"],
                     "badge": {"A": 1, "B": 2, "service": 3}[role],
                     "rights": ["send", "grant_reply"]},
                    f"{role}: fault channel differs")
            require(child["ipc_frame"] == child["space"][str(0xfffffff000)]["pa"],
                    f"{role}: IPC buffer binding differs")
        if role in ("A", "B"):
            badge = (1 << 63) | {"A": 3, "B": 4}[role]
            require(leaf[75] == {"type": "endpoint", "pa": endpoint,
                                 "badge": badge, "rights": ["send", "grant_reply"]},
                    f"{role}: call badge, endpoint or transfer right differs")
            require(leaf[1] == {"type": "notification",
                                "pa": child["bound_notification"], "badge": 0,
                                "rights": ["receive"]},
                    f"{role}: notification right differs")
        if role == "service":
            require(leaf[1] == {"type": "endpoint", "pa": endpoint, "badge": 0,
                                "rights": ["receive"]},
                    "service: endpoint authority differs")
        text = (0x200000, 0x201000, 0x202000) if is_monitor else (0x200000,)
        writable = [0xffffffd000, 0xfffffff000]
        writable += ([0x203000, 0x204000, 0x205000] if is_monitor else
                     [0x201000, 0xffffffc000])
        if role == "service":
            writable.append(0x40000000)
        wanted = {va: ["read", "execute"] for va in text}
        wanted.update({va: ["read", "write"] for va in writable})
        pages = {int(va): page for va, page in child["space"].items()}
        require({va: page["rights"] for va, page in pages.items()} == wanted,
                f"{role}: virtual mapping rights differ")
        frames.extend(page["pa"] for page in pages.values())
        require((0x40000000 in pages) == (role == "service"),
                f"{role}: direct store mapping")
    require(len(roots) == len(set(roots)) and len(frames) == len(set(frames)),
            "aliased root or child frame")
    require(children["service"]["space"][str(0x40000000)]["pa"] == store,
            "service store frame differs")
    monitor = {int(slot): cap for slot, cap in children["monitor"]["leaf"].items()}
    require(monitor[1]["type"] == "endpoint"
            and monitor[1]["rights"] == ["receive"]
            and monitor[1]["pa"] != endpoint
            and monitor[2]["type"] == "reply" and monitor[2]["rights"] == []
            and all(monitor[n] == {"type": "tcb", "pa": children[role]["tcb"]}
                    for n, role in ((10, "A"), (11, "B"), (12, "service"))),
            "monitor authority differs")


def check_history(history, snapshot):
    ingress = history["ingress"]
    require([(x["channel"], x["raw_tag"], x["word"], x["reply_to"])
             for x in ingress] ==
            [(3, REQUEST_TAG, 0, "A"), (4, REQUEST_TAG, 1, "B"),
             (3, REQUEST_TAG, 512, "A")], "wrong A0/B0/A2 history")
    require([x["reply"] for x in ingress] ==
            [[RESPONSE_TAG, 2, 11], [RESPONSE_TAG, 2, 22],
             [RESPONSE_TAG, 1, 0]], "wrong A0/B0/A2 replies")
    require(all(x["kernel_caller_tcb"] == snapshot["children"][x["reply_to"]]["tcb"]
                and x["return_tcb"] == x["kernel_caller_tcb"] for x in ingress),
            "reply belongs to another client")
    require(history["service_trace"] ==
            [[3, REQUEST_TAG, 0, 0, 0, 1, 2, 11],
             [4, REQUEST_TAG, 1, 1, 1, 1, 2, 22],
             [3, REQUEST_TAG, 512, 0, 512, 1, 1, 0]]
            and history["service_trace_count"] == 3,
            "wrong service-owned grant or result trace")


def check_record(directory):
    record_path = directory / "record.json"
    observe_path = directory / "observe.json"
    record = json.loads(record_path.read_text())
    observed = json.loads(observe_path.read_text())
    m51 = runpy.run_path(str(M51 / "run.py"))
    require(record["sources"] == m51["sources"]()
            and observed["record_sha256"] == sha(record_path)
            and observed["status"] == "LOCAL OBSERVATION; M5.1 ACCEPTANCE OPEN",
            "changed or incomplete M5.1 source/observation")
    require(record["artifacts"]["clean"]["loader.img"] == m51["PINS"]["loader.img"]
            and record["artifacts"]["restored"]["loader.img"]
            == m51["PINS"]["loader.img"]
            and record["artifacts"]["clean"]["capdl.json"] == m51["PINS"]["capdl.json"],
            "wrong M5.1 image")
    for name, artifacts in record["artifacts"].items():
        require(all(sha(directory / name / file) == digest
                    for file, digest in artifacts.items()),
                f"{name}: image changed")
        require(sha(directory / name / "initialiser.elf") == record["initialiser"]
                and sha(directory / name / "monitor.elf") == record["monitor"],
                f"{name}: setup ELF changed")
    require(sha(directory / "kernel.elf") == record["kernel"],
            "kernel changed")
    # Resolve the matching M4.0 control by content, not by a caller-supplied
    # path. M5.1's build previously checked this source-kernel provenance.
    matches = [p for p in (ROOT / ".evidence/m40-build").glob("*/manifest.json")
               if sha(p) == record["m40"]["manifest"]]
    require(bool(matches), "matching M4.0 source-kernel record missing")
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    require(any(m51["check_m40"](p.parent, m40) == record["m40"]
                for p in matches), "M4.0 source-kernel record changed")
    clean_spec = json.loads((directory / "clean/capdl.json").read_text())
    require(inspect(clean_spec, m51["PRIORITIES"]) == record["generated"],
            "generated policy changed")
    snapshot = observed["clean"]["installed"]
    check_intended(snapshot)
    require(observed["clean"]["initialiser_state_after_entries"] == 0
            and {e["role"] for e in observed["clean"]["entries"]}
            == {"A", "B", "service", "monitor"},
            "incomplete M5.1 entries")
    for name, marker in (("notify", "unintended installed CSpace authority"),
                         ("mapped", "forbidden installed store frame alias")):
        require(marker in observed["controls"][name],
                f"{name}: installed negative control missing")
    require(observed["restored"]["history"] == observed["history"],
            "M5.1 restored history differs")
    check_history(observed["history"], snapshot)
    return record, observed, m51


def trace_image(directory, qemu_sha, baseline, priorities):
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            breakpoint(remote, 0x220d88)
            snapshot = installed(remote, priorities=priorities)
            require(json.loads(json.dumps(snapshot)) == baseline,
                    "live installed authority changed")
            check_intended(json.loads(json.dumps(snapshot)))
            active = {pc for _, pc in STOPS}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            trace, other = [], []
            for attempt in range(48):
                remote.stop("c")
                regs = core_registers(remote)
                pc = regs[32]
                tcb = current(remote)
                role = next((name for name, child in snapshot["children"].items()
                             if child["tcb"] == tcb), None)
                require(pc in active and role is not None and regs[33] & 31 == 0,
                        f"stop {attempt}: unexpected breakpoint")
                remote.ok(f"z1,{pc:x},4")
                sample = dict(role=role, pc=pc, tcb=tcb, x0=regs[0], x1=regs[1],
                              cpu=read_cpu(remote),
                              installed_unchanged=sampled_authority(remote, snapshot))
                require(sample["cpu"] == EXPECTED,
                        f"stop {attempt}: unexpected processor authority")
                if (role, pc) in STOPS:
                    ordinal = len(trace)
                    require(ordinal < len(STOPS), "excess workload stop")
                    trace.append(sample)
                else:
                    other.append(sample)
                remote.stop("s")
                remote.ok(f"Z1,{pc:x},4")
                if len(trace) == len(STOPS):
                    break
            else:
                raise Mismatch("incomplete A0/B0/A2 switch sequence")
            check_switches(trace)
            require([x["x0"] for x in trace if x["role"] == "service"] == [3, 4, 3]
                    and all(x["x1"] == REQUEST_TAG for x in trace
                            if x["role"] == "service"),
                    "wrong live service badge or request tag")
            return dict(command=command, installed=snapshot, switches=trace,
                        other_stops=other)
        finally:
            vm.kill()


def direct_store_access(directory, qemu_sha, baseline, priorities, case):
    """At A's normal completion, inject one EL0 load or store in a disposable VM."""
    require(case in ("store_read", "store_write"), "unknown direct store trial")
    opcode = READ_FROM_X12 if case == "store_read" else WRITE_TO_X12
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            breakpoint(remote, 0x220d88)
            snapshot = installed(remote, priorities=priorities)
            require(json.loads(json.dumps(snapshot)) == baseline,
                    "direct trial installed authority changed")
            for _ in range(48):
                regs = breakpoint(remote, A_DONE)
                if current(remote) == snapshot["children"]["A"]["tcb"]:
                    break
                remote.stop("s")
            else:
                raise Mismatch("A completion missing in direct trial")
            require(regs[33] & 31 == 0 and regs[32] == A_DONE,
                    "wrong direct-trial user stop")
            entry_authority(remote, snapshot, "A")
            require(read_cpu(remote) == EXPECTED, "direct trial CPU policy changed")
            original = remote.read(A_DONE, 4)
            require(original == bytes.fromhex("c0035fd6"),
                    "wrong original A completion instruction")
            remote.ok("Qqemu.PhyMemMode:1")
            before_store = sha256(remote.read(snapshot["store_frame"], 48)).hexdigest()
            remote.ok("Qqemu.PhyMemMode:0")
            require(before_store ==
                    "d04d6e325ccc4b475b34590077f36d5ff1e9083d4e82d9b9285666fb840f6bab",
                    "normal A0/B0/A2 store state missing")
            remote.ok(f"M{A_DONE:x},4:{opcode.hex()}")
            require(remote.read(A_DONE, 4) == opcode,
                    "direct trial instruction injection failed")
            remote.ok("Pc=" + struct.pack("<Q", STORE).hex())
            if case == "store_write":
                remote.ok("Pa=" + struct.pack("<Q", 0x5a).hex())
            require(core_registers(remote)[12] == STORE
                    and (case != "store_write" or core_registers(remote)[10] == 0x5a),
                    "direct trial operand registers differ")
            call = kernel_stop(remote, VM_FAULT)
            require(call[0] == (1 << 39) + snapshot["children"]["A"]["tcb"]
                    and call[1] == 0 and current(remote) == snapshot["children"]["A"]["tcb"],
                    "data fault belongs to another user")
            remote.ok("Qqemu.PhyMemMode:1")
            saved_pc = int.from_bytes(remote.read(snapshot["children"]["A"]["tcb"]
                                                  + 0x110, 8), "little")
            saved_x12 = int.from_bytes(remote.read(snapshot["children"]["A"]["tcb"]
                                                   + 12 * 8, 8), "little")
            saved_x10 = int.from_bytes(remote.read(snapshot["children"]["A"]["tcb"]
                                                   + 10 * 8, 8), "little")
            remote.ok("Qqemu.PhyMemMode:0")
            require(saved_pc == A_DONE and saved_x12 == STORE
                    and (case != "store_write" or saved_x10 == 0x5a),
                    "fault did not originate at injected A access")
            decision = kernel_stop(remote, VM_RECORD)
            require((decision[2], decision[3]) == fault(case),
                    f"wrong kernel {case} fault {(hex(decision[2]), hex(decision[3]))}")
            remote.ok("Qqemu.PhyMemMode:1")
            after_store = sha256(remote.read(snapshot["store_frame"], 48)).hexdigest()
            remote.ok("Qqemu.PhyMemMode:0")
            require(after_store == before_store, "service store changed on denied access")
            return dict(command=command, role="A", case=case, stopped_at=A_DONE,
                        original_opcode=original.hex(), injected_opcode=opcode.hex(),
                        address=STORE, saved_pc=saved_pc, saved_x12=saved_x12,
                        saved_x10=saved_x10,
                        kernel_fault=VM_FAULT, kernel_record=VM_RECORD,
                        fault_word=decision[2], esr=decision[2] >> 32, far=decision[3],
                        store_before=before_store, store_after=after_store,
                        result="kernel VM fault before user access completed")
        finally:
            vm.kill()


def other_binding_call(directory, qemu_sha, baseline, priorities):
    """Attempt A's B0 claim through an absent A CPtr; inspect kernel rejection."""
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        stage = "boot"
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            breakpoint(remote, 0x220d88)
            snapshot = installed(remote, priorities=priorities)
            require(json.loads(json.dumps(snapshot)) == baseline,
                    "other-binding trial installed authority changed")
            require(OTHER_CPTR not in snapshot["children"]["A"]["leaf"]
                    and snapshot["children"]["A"]["leaf"][75]["badge"]
                    == (1 << 63) | 3,
                    "A unexpectedly has another call binding")
            for _ in range(48):
                regs = breakpoint(remote, A_DONE)
                if current(remote) == snapshot["children"]["A"]["tcb"]:
                    break
                remote.stop("s")
            else:
                raise Mismatch("A completion missing in other-binding trial")
            require(regs[33] & 31 == 0 and read_cpu(remote) == EXPECTED,
                    "other-binding trial wrong user or processor state")
            entry_authority(remote, snapshot, "A")
            original = remote.read(A_DONE, 4)
            require(original == bytes.fromhex("c0035fd6"),
                    "other-binding trial wrong original opcode")
            service_frame = snapshot["children"]["service"]["space"][0x201000]["pa"]
            remote.ok("Qqemu.PhyMemMode:1")
            before_count = int.from_bytes(remote.read(service_frame + 0x488, 8), "little")
            before_store = sha256(remote.read(snapshot["store_frame"], 48)).hexdigest()
            remote.ok("Qqemu.PhyMemMode:0")
            require(before_count == 3 and before_store ==
                    "d04d6e325ccc4b475b34590077f36d5ff1e9083d4e82d9b9285666fb840f6bab",
                    "normal history missing before other-binding attempt")
            remote.ok(f"M{A_DONE:x},4:{CALL_FROM_A.hex()}")
            require(remote.read(A_DONE, 4) == CALL_FROM_A,
                    "other-binding SVC injection failed")
            for number, value in ((0, OTHER_CPTR), (1, REQUEST_TAG), (2, 1),
                                  (3, 0), (4, 0), (5, 0), (6, 0), (7, 2**64 - 1)):
                remote.ok(f"P{number:x}=" + struct.pack("<Q", value).hex())
            request = core_registers(remote)
            require(request[:8] == (OTHER_CPTR, REQUEST_TAG, 1, 0, 0, 0, 0,
                                    2**64 - 1), "other-binding call operands differ")
            stage = "capability lookup decision"
            for pc in (INVALID_CAP, LOOKUP_FAIL):
                remote.ok(f"Z1,{pc:x},4")
            remote.stop("c")
            invalid = core_registers(remote)
            for pc in (INVALID_CAP, LOOKUP_FAIL):
                remote.ok(f"z1,{pc:x},4")
            require(invalid[32] in (INVALID_CAP, LOOKUP_FAIL),
                    "other-binding call missed both capability checks")
            require(current(remote) == snapshot["children"]["A"]["tcb"]
                    and invalid[33] & 31 in (8, 9),
                    "invalid-capability branch belongs to another user")
            require(invalid[32] == INVALID_CAP,
                    f"other-binding lookup failed before null-cap decode at {invalid[32]:#x}")
            remote.ok("Qqemu.PhyMemMode:1")
            saved_pc = int.from_bytes(remote.read(snapshot["children"]["A"]["tcb"]
                                                  + 0x110, 8), "little")
            saved_cptr = int.from_bytes(remote.read(snapshot["children"]["A"]["tcb"],
                                                    8), "little")
            remote.ok("Qqemu.PhyMemMode:0")
            require(saved_pc == A_DONE and saved_cptr == OTHER_CPTR,
                    "invalid capability did not originate at A's injected call")
            stage = "syscall-error return"
            error = kernel_stop(remote, ERROR_RETURN)
            require(error[0] == 3 and current(remote) == snapshot["children"]["A"]["tcb"],
                    "kernel did not return invalid-capability error")
            entry_authority(remote, snapshot, "A")
            remote.ok("Qqemu.PhyMemMode:1")
            error_type = int.from_bytes(remote.read(ERROR_TYPE, 8), "little")
            after_count = int.from_bytes(remote.read(service_frame + 0x488, 8), "little")
            after_store = sha256(remote.read(snapshot["store_frame"], 48)).hexdigest()
            remote.ok("Qqemu.PhyMemMode:0")
            require(error_type == 2 and after_count == before_count
                    and after_store == before_store,
                    "other-binding attempt reached service or changed store")
            return dict(command=command, role="A", case="other_binding",
                        cptr=OTHER_CPTR, claim_word=1, request_tag=REQUEST_TAG,
                        original_opcode=original.hex(), injected_opcode=CALL_FROM_A.hex(),
                        saved_pc=saved_pc, saved_cptr=saved_cptr,
                        invalid_cap_branch=invalid[32], error_branch=ERROR_RETURN,
                        kernel_error=error[0], kernel_error_type=error_type,
                        service_trace_before=before_count, service_trace_after=after_count,
                        store_before=before_store, store_after=after_store,
                        result="kernel rejected absent CPtr before service ingress; user resume unobserved")
        except TimeoutError as exc:
            raise Mismatch(f"other-binding trial timed out at {stage}") from exc
        finally:
            vm.kill()


def check():
    import unittest
    spec = importlib.util.spec_from_file_location("m53_policy_tests",
                                                  HERE / "test_enforcement.py")
    module = importlib.util.module_from_spec(spec)
    prior = sys.modules.get("run")
    sys.modules["run"] = sys.modules[__name__]
    try:
        spec.loader.exec_module(module)
    finally:
        if prior is None:
            del sys.modules["run"]
        else:
            sys.modules["run"] = prior
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    require(result.wasSuccessful(), "offline policy checks failed")
    print("PASS M5.3 offline policy checks; live authority UNOBSERVED")


def all_gate(directory):
    check()
    before = sources()
    record, observed, m51 = check_record(directory)
    result = trace_image(directory / "clean", record["m40"]["qemu"],
                         observed["clean"]["installed"], m51["PRIORITIES"])
    require(json.loads(json.dumps(result["installed"])) == observed["clean"]["installed"],
            "M5.1 and M5.3 installed state differ")
    reader = runpy.run_path(str(M51 / "read_observe.py"))
    denied = {}
    restorations = {}
    for case in ("store_read", "store_write"):
        denied[case] = direct_store_access(directory / "clean", record["m40"]["qemu"],
                                           observed["clean"]["installed"],
                                           m51["PRIORITIES"], case)
        restored = reader["history"](directory / "restored", record["m40"]["qemu"],
                                     result["installed"], m51["PRIORITIES"])
        require(json.loads(json.dumps(restored)) == observed["history"],
                f"{case}: clean restoration differs")
        restorations[case] = sha256(json.dumps(restored, sort_keys=True,
                                               default=list).encode()).hexdigest()
    other = other_binding_call(directory / "clean", record["m40"]["qemu"],
                               observed["clean"]["installed"], m51["PRIORITIES"])
    restored = reader["history"](directory / "restored", record["m40"]["qemu"],
                                 result["installed"], m51["PRIORITIES"])
    require(json.loads(json.dumps(restored)) == observed["history"],
            "other-binding trial clean restoration differs")
    restorations["other_binding"] = sha256(json.dumps(restored, sort_keys=True,
                                                    default=list).encode()).hexdigest()
    final_record, final_observed, _ = check_record(directory)
    require(final_record == record and final_observed == observed,
            "M5.1 record changed during M5.3 observation")
    require(sources() == before, "M5.3 source changed during check")
    evidence_root = ROOT / ".evidence/m53-enforcement"
    evidence_root.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(dir=evidence_root))
    payload = dict(sources=before, m51_record=sha(directory / "record.json"),
                   m51_observe=sha(directory / "observe.json"),
                   m40_manifest=record["m40"]["manifest"],
                   kernel=record["kernel"], loader=record["artifacts"]["clean"]["loader.img"],
                   generated=record["generated"], live=result,
                   direct_store_access=denied, other_binding_call=other,
                   restored_histories=restorations,
                   restored_history_sha256=sha256(json.dumps(observed["history"],
                                                      sort_keys=True).encode()).hexdigest(),
                   status="LOCAL SWITCH, AUTHORITY, STORE AND ABSENT-CAP DENIALS; OTHER TRIALS OPEN")
    (out / "result.json").write_text(json.dumps(payload, indent=2) + "\n")
    print("M5.3 switch roles", [s["role"] for s in result["switches"]])
    print("M5.3 direct A store faults",
          {case: (hex(item["esr"]), hex(item["far"])) for case, item in denied.items()})
    print("M5.3 other binding", other["cptr"], other["kernel_error"])
    print("Evidence", out.relative_to(ROOT))
    print("PASS M5.3 exact-image switch, authority, store faults and absent-cap rejection; other trials OPEN")


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m5.3", description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--record", type=Path, help="matching M5.1 evidence directory")
    args = parser.parse_args()
    if args.action == "check":
        require(args.record is None, "check takes no record")
        check()
    else:
        require(args.record is not None, "all requires --record")
        all_gate(args.record.resolve())


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        sys.exit(f"FAIL M5.3: {exc}")
