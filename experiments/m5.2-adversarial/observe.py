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


def history(directory, qemu_sha, snapshot, case):
    done = symbols(directory / "A.elf", ("M5_DONE", "M5_RESULTS"))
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
            active = {done["M5_DONE"], service["protected"]}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            ingress = []
            stops = []
            for _ in range(128):
                remote.stop("c")
                regs = core_registers(remote)
                pc, tcb = regs[32], current(remote)
                stops.append((pc, tcb))
                require(pc in active, "unexpected variant debugger stop")
                if pc == service["protected"] and tcb == snapshot["children"]["service"]["tcb"]:
                    channel, tag = regs[:2]
                    require(channel in (3, 4), "unexpected service channel")
                    ipc = int.from_bytes(remote.read(0x201000, 8), "little")
                    require(ipc == 0xfffffff000, "variant service IPC pointer changed")
                    word = phys_word(remote, ipc + 8)
                    remote.ok("Qqemu.PhyMemMode:1")
                    link = Walker(remote.read).words(reply, 3)
                    remote.ok("Qqemu.PhyMemMode:0")
                    role = "A" if channel == 3 else "B"
                    require(link == (PPTR_BASE + snapshot["children"][role]["tcb"], 0, 0),
                            "variant kernel reply object points to wrong caller")
                    ingress.append(dict(channel=channel, tag=tag, word=word,
                                        reply_to=role, tcb=tcb))
                    require(role == "A", "B reached service before A probe")
                    remote.ok(f"z1,{pc:x},4")
                    active.remove(pc)
                    continue
                if pc == done["M5_DONE"] and tcb == snapshot["children"]["A"]["tcb"]:
                    break
                # A breakpoint is global to the QEMU CPU, not scoped to a
                # protection domain. Step past same-VA code in another role.
                remote.ok(f"z1,{pc:x},4")
                remote.stop("s")
                remote.ok(f"Z1,{pc:x},4")
            else:
                raise Mismatch(f"A call did not return to M5_DONE within 128 debugger stops: {stops}")
            a_page = snapshot["children"]["A"]["space"].get(done["M5_RESULTS"] & ~0xfff)
            s_page = snapshot["children"]["service"]["space"].get(
                service["M5_SERVICE_TRACE"] & ~0xfff)
            require(a_page is not None and s_page is not None,
                    "variant result or trace frame not installed")
            remote.ok("Qqemu.PhyMemMode:1")
            a = struct.unpack("<8Q", remote.read(a_page["pa"] +
                                                (done["M5_RESULTS"] & 0xfff), 64))
            count = phys_word(remote, s_page["pa"] +
                             (service["M5_TRACE_COUNT"] & 0xfff))
            require(count <= 16, "variant trace count overflow")
            trace = struct.unpack(f"<{count * 8}Q",
                                  remote.read(s_page["pa"] +
                                              (service["M5_SERVICE_TRACE"] & 0xfff),
                                              count * 64))
            offered_cptr = phys_word(remote, snapshot["children"]["A"]["ipc_frame"] + 122 * 8)
            remote.ok("Qqemu.PhyMemMode:0")
            authority_after_call = {
                role: M50O["entry_authority"](remote, snapshot, role)
                for role in ROLES
            }
            return dict(ingress=ingress, client=list(a),
                        trace=[list(trace[i:i + 8]) for i in range(0, len(trace), 8)],
                        symbols=dict(A=done, service=service), done_tcb=tcb,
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


def verify_case(case, result):
    raw_tag, word, grant, policy = REQUESTS[case]
    client = result["client"]
    require(all(result["authority_after_call"].values())
            and set(result["authority_after_call"]) == set(ROLES),
            f"{case}: post-call authority not rechecked")
    require(client[:3] == [2, raw_tag, word]
            and client[3] == RESPONSE_TAG,
            f"{case}: attacker did not get the expected reply")
    ingress = result["ingress"]
    delivered = REQUEST_TAG if case in NORMALIZED else raw_tag
    require(len(ingress) == 1 and ingress[0]["channel"] == 3
            and ingress[0]["reply_to"] == "A"
            and ingress[0]["tag"] == delivered,
            f"{case}: kernel caller or delivered tag differs")
    rows = result["trace"]
    require(len(rows) == 2 and rows[1] ==
            [4, REQUEST_TAG, 1, 1, 1, 1, 2, 22],
            f"{case}: peer read or service trace differs")
    first = rows[0]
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
    record = json.loads(record_path.read_text())
    require(record["sources"] == M52["sources"](M51),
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
        verdict = verify_case(case, result)
        output[case] = dict(installed=live["installed"],
                            entries=live["entries"], history=result,
                            verdict=verdict)
        print(case, verdict, result["client"][:6])
    for field, value in (("offered_cptr", 0), ("authority_after_call", {})):
        altered_result = copy.deepcopy(output["extra_cap"]["history"])
        altered_result[field] = value
        try:
            verify_case("extra_cap", altered_result)
        except Mismatch:
            pass
        else:
            raise Mismatch(f"altered offered-cap {field} accepted")
    check_artifacts(directory, record)
    require(record["sources"] == M52["sources"](M51),
            "M5.2 source or image changed during observation")
    (directory / "observe.json").write_text(json.dumps(
        dict(record_sha256=sha(record_path), cases=output,
             altered_record="REJECTED",
             altered_offered_cap="REJECTED",
             status="DELIVERED-MESSAGE POLICY HOLDS; M5.2 ACCEPTANCE OPEN"),
        indent=2) + "\n")
    print("M5.2 live variants observed; delivered-message policy holds; acceptance OPEN")
