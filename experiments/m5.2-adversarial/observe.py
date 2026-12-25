"""Read kernel-installed authority, callback ingress and denial return on each variant."""

from hashlib import sha256
import json
import copy
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "m5.0-layout"))
M50O = runpy.run_path(str(HERE.parent / "m5.0-layout/observe.py"))
M50R = runpy.run_path(str(HERE.parent / "m5.0-layout/run.py"))
M51 = runpy.run_path(str(HERE.parent / "m5.1-read/run.py"))
M52 = runpy.run_path(str(HERE / "run.py"))
require = M51["require"]
Mismatch = M51["Mismatch"]
Remote = M50O["Remote"]
Walker = M50O["Walker"]
core_registers = M50O["core_registers"]
current = M50O["current"]
installed = M50O["installed"]
qemu_command = M50O["qemu_command"]
capture = M50O["capture"]
PPTR_BASE = M50O["PPTR_BASE"]
START_THREADS = M50O["START_THREADS"]
ROLES = {"A": "A.elf", "B": "B.elf", "service": "service.elf",
         "monitor": "monitor.elf"}
REQUEST_TAG = (0x4b5 << 12) | 1
RESPONSE_TAG = (0x4b6 << 12) | 2
NONE = 2**64 - 1
REQUESTS = {
    "forged_b0": (REQUEST_TAG, 1, 0, 1),
    "forged_b2": (REQUEST_TAG, 513, 512, 1),
    "wrong_a1": (REQUEST_TAG, 256, NONE, 1),
    "wrong_a3": (REQUEST_TAG, 768, NONE, 1),
    "absent_a0": (REQUEST_TAG, 0, NONE, 1),
    "absent_a2": (REQUEST_TAG, 512, NONE, 1),
    "mismatch_a0": (REQUEST_TAG, 0, 512, 1),
    "mismatch_a2": (REQUEST_TAG, 512, 0, 1),
    "bad_label": ((0x4b4 << 12) | 1, 0, NONE, NONE),
    "no_word": (0x4b5 << 12, 0, NONE, NONE),
    "two_words": ((0x4b5 << 12) | 2, 0, NONE, NONE),
    "high_bits": (REQUEST_TAG, 65536, NONE, NONE),
    "extra_cap": (REQUEST_TAG | (1 << 7), 0, 0, 1),
    "unwrapped_cap": (REQUEST_TAG | (1 << 9), 0, 0, 1),
    "offered_unwrapped": (REQUEST_TAG | (1 << 7) | (1 << 9), 0, 0, 1),
}
NORMALIZED = {"extra_cap", "unwrapped_cap", "offered_unwrapped"}
OFFERED = {"extra_cap", "offered_unwrapped"}


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def symbols(elf, names):
    output = subprocess.check_output(["xcrun", "llvm-nm", "--defined-only", str(elf)],
                                     text=True, timeout=15)
    found = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in names:
            found[parts[2]] = int(parts[0], 16)
    require(set(found) == set(names), f"missing pinned ELF symbols {set(names) - set(found)}")
    return found


def phys_word(remote, address):
    return int.from_bytes(remote.read(address, 8), "little")


B_DONE = 0x20006c  # ret from init in the pinned M5.1 B image
MALFORMED = {"bad_label", "no_word", "two_words", "high_bits"}
PROTECTED = 0x200054
CALLBACK_SHA = "6038b8f1fc22acccf99a3a5adf17839f6ba148f276a5ad567cb1ded07d8899cb"
MAX_DENIAL_INSTRUCTIONS = 42


def denial_path(case):
    """Reviewed linked A64 paths for A's first invocation, through RET inclusive."""
    require(case in MALFORMED, "no malformed-message path for this case")
    # The channel test at 0x200088 selects A. With an available trace
    # slot the tag mismatch at 0x2000c8 skips MR0. A valid tag with high
    # bits in MR0 takes the fall-through denial at 0x2000e4 instead.
    ranges = [(0x54, 0x88)]
    if case == "high_bits":
        ranges += [(0x9c, 0xec), (0x220, 0x224), (0x20c, 0x21c)]
    else:
        ranges += [(0x9c, 0xc8), (0x1f8, 0x21c)]
    return [0x200000 + pc for start, end in ranges for pc in range(start, end + 4, 4)]


def step_denial(remote, regs, service_tcb, case):
    """Stop at every guest instruction in the pinned parser through its return."""
    digest = sha256(remote.read(PROTECTED, 0x22c)).hexdigest()
    require(digest == CALLBACK_SHA, "changed live protected callback")
    link = regs[30]
    sampled = []
    for expected in denial_path(case):
        require(len(sampled) < MAX_DENIAL_INSTRUCTIONS and regs[32] == expected
                and regs[33] & 31 == 0 and current(remote) == service_tcb,
                f"{case}: unexpected PC, TCB or denial bound exceeded")
        sampled.append(regs[32])
        remote.stop("s")
        regs = core_registers(remote)
    require(regs[32] == link and regs[33] & 31 == 0
            and regs[0] == RESPONSE_TAG and current(remote) == service_tcb,
            f"{case}: callback did not return a reply to the runtime")
    return dict(sha256=digest, pcs=sampled, return_pc=regs[32], tag=regs[0])


def history(directory, qemu_sha, snapshot, case):
    done = symbols(directory / "A.elf", ("M5_DONE", "M5_RESULTS"))
    peer = symbols(directory / "B.elf", ("M5_RESULTS",))
    service = symbols(directory / "service.elf",
                      ("protected", "M5_SERVICE_TRACE", "M5_TRACE_COUNT"))
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(qemu_command(qemu_sha), cwd=directory,
                                         stdin=guest, stdout=guest,
                                         stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 30
            remote.stop("?")
            M50O["breakpoint"](remote, START_THREADS)
            require(installed(remote, priorities=M51["PRIORITIES"]) == snapshot,
                    "variant installed state changed before first resume")
            reply = snapshot["children"]["service"]["leaf"][4]["pa"]
            children = snapshot["children"]
            active = {done["M5_DONE"], service["protected"], B_DONE}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            ingress = []
            returns = {}
            denial = None
            for _ in range(128):
                remote.stop("c")
                regs = core_registers(remote)
                pc, tcb = regs[32], current(remote)
                require(pc in active and regs[33] & 31 == 0,
                        "unexpected variant debugger stop")
                remote.ok(f"z1,{pc:x},4")
                stepped = False
                if pc == service["protected"] and tcb == children["service"]["tcb"]:
                    channel, tag = regs[:2]
                    require(channel in (3, 4) and len(ingress) < 2
                            and channel not in {entry["channel"] for entry in ingress},
                            f"duplicate or unexpected service channel {channel}")
                    role = "A" if channel == 3 else "B"
                    ipc = phys_word(remote, 0x201000)
                    require(ipc == 0xfffffff000, "variant service IPC pointer changed")
                    length = tag & 0x7f
                    require(length <= 2, "unexpected delivered message length")
                    words = [phys_word(remote, ipc + 8 * (i + 1)) for i in range(length)]
                    remote.ok("Qqemu.PhyMemMode:1")
                    link = Walker(remote.read).words(reply, 3)
                    remote.ok("Qqemu.PhyMemMode:0")
                    require(link == (PPTR_BASE + children[role]["tcb"], 0, 0),
                            "variant kernel reply object points to wrong caller")
                    ingress.append(dict(channel=channel, tag=tag, words=words,
                                        reply_to=role, tcb=tcb, link=list(link)))
                    if role == "A" and case in MALFORMED:
                        denial = step_denial(remote, regs, tcb, case)
                        stepped = True
                    if len(ingress) == 2:
                        active.remove(pc)
                elif pc == done["M5_DONE"] and tcb == children["A"]["tcb"]:
                    returns["A"] = tcb
                    active.remove(pc)
                elif pc == B_DONE and tcb == children["B"]["tcb"]:
                    returns["B"] = tcb
                    active.remove(pc)
                # Hardware breakpoints are global across address spaces.
                if pc in active:
                    if not stepped:
                        remote.stop("s")
                    remote.ok(f"Z1,{pc:x},4")
                if not active:
                    break
            else:
                raise Mismatch("missing call or client return within 128 debugger stops")

            def frame(role, va):
                page = children[role]["space"].get(va & ~0xfff)
                require(page is not None and page["rights"] == ["read", "write"],
                        f"{role}: missing result frame")
                return page["pa"] + (va & 0xfff)

            a_address = frame("A", done["M5_RESULTS"])
            b_address = frame("B", peer["M5_RESULTS"])
            trace_address = frame("service", service["M5_SERVICE_TRACE"])
            require(len({a_address >> 12, b_address >> 12, trace_address >> 12,
                         snapshot["store_frame"] >> 12}) == 4, "result frames alias")
            remote.ok("Qqemu.PhyMemMode:1")
            a = struct.unpack("<8Q", remote.read(a_address, 64))
            b = struct.unpack("<16Q", remote.read(b_address, 128))
            count = phys_word(remote, frame("service", service["M5_TRACE_COUNT"]))
            require(count == 2, "expected exactly two service calls")
            trace = struct.unpack("<16Q", remote.read(trace_address, 128))
            offered_cptr = phys_word(remote, snapshot["children"]["A"]["ipc_frame"] + 122 * 8)
            remote.ok("Qqemu.PhyMemMode:0")
            authority_after_call = {
                role: M50O["entry_authority"](remote, snapshot, role)
                for role in ROLES
            }
            return dict(ingress=ingress, client=list(a), peer=list(b), denial=denial,
                        trace=[list(trace[i:i + 8]) for i in range(0, len(trace), 8)],
                        symbols=dict(A=done, B=peer, service=service), returns=returns,
                        offered_cptr=offered_cptr,
                        authority_after_call=authority_after_call)
        finally:
            vm.kill()


def check_artifacts(directory, record):
    require(set(record["cases"]) == set(REQUESTS), "missing variant case")
    require(record["kernel"] == M50R["PINS"]["restricted_kernel"]
            and record["base_loader"] == M51["PINS"]["loader.img"],
            "wrong M5.2 source kernel or M5.1 baseline")
    for case, entry in record["cases"].items():
        path = directory / case
        hashes = entry["hashes"]
        require(entry["kernel_payload"]["sha256"] ==
                "0729c269a0619be34bb1a1ed8034c1b14ccdad82705c2e7666e4cb4e2d098bb0",
                f"{case}: wrong full kernel payload record")
        require((hashes["loader.img"], hashes["A.elf"],
                 hashes["service.elf"], hashes["capdl.json"]) == M52["PINS"][case]
                and hashes["B.elf"] == M51["PINS"]["B.elf"]
                and hashes["initialiser.elf"] == M50R["PINS"]["initialiser"]
                and hashes["monitor.elf"] == M50R["PINS"]["monitor"],
                f"{case}: record differs from reviewed image pins")
        require(all(sha(path / name) == digest
                    for name, digest in hashes.items()),
                f"{case}: changed image before live observation")


def verify_case(case, result, children):
    raw_tag, word, grant, policy = REQUESTS[case]
    client = result["client"]
    require(result["authority_after_call"] == {role: True for role in ROLES},
            f"{case}: post-call authority not rechecked")
    require(result["returns"] == {role: children[role]["tcb"] for role in ("A", "B")},
            f"{case}: missing client return")
    require(len(client) == 8 and client[:4] == [2, raw_tag, word, RESPONSE_TAG]
            and client[6:] == [NONE, NONE],
            f"{case}: A did not get the expected reply")
    require(result["peer"] == [2, 1, RESPONSE_TAG, 2, 22] + [NONE] * 11,
            f"{case}: B did not get the expected reply")
    delivered = REQUEST_TAG if case in NORMALIZED else raw_tag
    words = [] if case == "no_word" else [word]
    if case == "two_words":
        words.append(0xfeed)
    expected = [dict(channel=channel, tag=tag, words=payload, reply_to=role,
                     tcb=children["service"]["tcb"],
                     link=[PPTR_BASE + children[role]["tcb"], 0, 0])
                for channel, tag, payload, role in
                ((3, delivered, words, "A"), (4, REQUEST_TAG, [1], "B"))]
    require(len(result["ingress"]) == 2
            and sorted(result["ingress"], key=lambda entry: entry["channel"]) == expected,
            f"{case}: delivered message or route differs")
    denial = result["denial"]
    if case in MALFORMED:
        require(denial and denial["sha256"] == CALLBACK_SHA
                and denial["pcs"] == denial_path(case)
                and len(denial["pcs"]) <= MAX_DENIAL_INSTRUCTIONS
                and denial["tag"] == RESPONSE_TAG,
                f"{case}: incorrect compiled denial trace")
    else:
        require(denial is None, f"{case}: unexpected malformed path")
    rows = result["trace"]
    require(len(rows) == 2 and sorted(row[0] for row in rows) == [3, 4],
            f"{case}: missing or duplicate service callback trace")
    by_channel = {row[0]: row for row in rows}
    require(by_channel[4] == [4, REQUEST_TAG, 1, 1, 1, 1, 2, 22],
            f"{case}: peer read or service trace differs")
    first = by_channel[3]
    observed_word = NONE if case in {"bad_label", "no_word", "two_words"} else word
    require(first[:6] == [3, delivered, observed_word, 0, grant, policy],
            f"{case}: caller, parser, grant or policy path differs")
    if case in NORMALIZED:
        if case in OFFERED:
            require(result["offered_cptr"] == 75,
                    f"{case}: A did not offer its real endpoint cap")
        require(client[4:6] == [2, 11] and first[6:] == [2, 11],
                f"{case}: normalization observation changed")
        return "KERNEL NORMALIZED CAP METADATA; no installed authority change; A0 Value(11)"
    require(client[4:6] == [0, 0] and first[6:] == [0, 0],
            f"{case}: denial absent or value disclosed")
    return "DENIED"


def observe(directory):
    directory = Path(directory)
    record_path = directory / "record.json"
    record_sha = sha(record_path)
    record = json.loads(record_path.read_text())
    require(sha(record_path) == record_sha and record["sources"] == M52["sources"](M51),
            "M5.2 source changed before observation")
    check_artifacts(directory, record)
    altered = copy.deepcopy(record)
    altered["cases"]["forged_b0"]["hashes"]["loader.img"] = "0" * 64
    try:
        check_artifacts(directory, altered)
    except Mismatch as exc:
        require("forged_b0: record differs from reviewed image pins" in str(exc),
                "altered record rejected for the wrong reason")
    else:
        raise Mismatch("altered variant record accepted")
    qemu_sha = record["m40"]["qemu"]
    output = {}
    for case, entry in record["cases"].items():
        path = directory / case
        live = capture(path, qemu_sha, M51["PRIORITIES"], ROLES)
        result = history(path, qemu_sha, live["installed"], case)
        verdict = verify_case(case, result, live["installed"]["children"])
        output[case] = dict(installed=live["installed"],
                            entries=live["entries"], history=result,
                            verdict=verdict)
        print(case, verdict, result["client"][:6])
    for field, value in (("offered_cptr", 0), ("authority_after_call", {})):
        altered_result = copy.deepcopy(output["extra_cap"]["history"])
        altered_result[field] = value
        try:
            verify_case("extra_cap", altered_result, output["extra_cap"]["installed"]["children"])
        except Mismatch:
            pass
        else:
            raise Mismatch(f"altered offered-cap {field} accepted")
    check_artifacts(directory, record)
    require(sha(record_path) == record_sha and record["sources"] == M52["sources"](M51),
            "M5.2 source or image changed during observation")
    (directory / "observe.json").write_text(json.dumps(
        dict(record_sha256=record_sha, cases=output,
             altered_record="REJECTED",
             altered_offered_cap="REJECTED",
             status="DELIVERED-MESSAGE POLICY HOLDS; M5.2 ACCEPTANCE OPEN"),
        indent=2) + "\n")
    print("M5.2 live variants observed; delivered-message policy holds; acceptance OPEN")
