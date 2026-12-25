"""Observe the distinct offered cap at the real kernel call boundary."""

from hashlib import sha256
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "experiments/m5.0-layout"))
sys.path.insert(0, str(ROOT / "experiments/m5.1-read"))
from observe import (PPTR_BASE, START_THREADS, Remote, Walker, breakpoint,
                     core_registers, current, entry_authority, installed,
                     qemu_command)  # noqa: E402
from policy import Mismatch, require  # noqa: E402
from read_observe import REQUEST_TAG, RESPONSE_TAG  # noqa: E402

FIRST_EXTRA_CAP_WORD = 122
B_DONE = 0x20006c  # Pinned unchanged M5.1 B ELF, return from init.
A_ISSUE = 0x200070  # svc #0 in the pinned disposable A ELF.
A_ELF_SHA256 = "38b077f5f6eed7c7dff82ba81527813782e645872416f5f764fa93e93ae8a0c7"
NONE = 2**64 - 1


def symbols(elf, names):
    output = subprocess.check_output(
        ["xcrun", "llvm-nm", "--defined-only", str(elf)],
        text=True, timeout=15)
    result = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in names:
            result[parts[2]] = int(parts[0], 16)
    require(set(result) == set(names), f"missing ELF symbols {set(names) - set(result)}")
    return result


def physical(remote, address, size):
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        return remote.read(address, size)
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def frame(children, role, address):
    page = children[role]["space"].get(address & ~0xfff)
    require(page and page["rights"] == ["read", "write"],
            f"{role}: result frame missing or not writable")
    return page["pa"] + (address & 0xfff)


def trial(directory, qemu_sha, snapshot):
    """Require two kernel-bound calls and both returns on one variant boot."""
    a_symbols = symbols(directory / "A.elf", ("M5_TRANSFER_DONE", "M5_TRANSFER_RESULTS"))
    require(sha256((directory / "A.elf").read_bytes()).hexdigest() == A_ELF_SHA256,
            "A issue PC is not pinned to this ELF")
    b_symbols = symbols(directory / "B.elf", ("M5_RESULTS",))
    s_symbols = symbols(directory / "service.elf",
                        ("protected", "M5_SERVICE_TRACE", "M5_TRACE_COUNT"))
    children = snapshot["children"]
    reply_pa = children["service"]["leaf"][4]["pa"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(qemu_command(qemu_sha), cwd=directory,
                                         stdin=guest, stdout=guest,
                                         stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 40
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            require(installed(remote, priorities={"A": 2, "B": 1, "service": 3})
                    == snapshot, "offered-cap installed authority changed before release")
            active = {A_ISSUE, a_symbols["M5_TRANSFER_DONE"], B_DONE,
                      s_symbols["protected"]}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            ingress = []
            returns = set()
            issue = None
            for _ in range(100):
                remote.stop("c")
                regs = core_registers(remote)
                pc, tcb = regs[32], current(remote)
                require(pc in active and regs[33] & 31 == 0,
                        "unexpected transfer-trial breakpoint")
                remote.ok(f"z1,{pc:x},4")
                if pc == A_ISSUE and tcb == children["A"]["tcb"]:
                    require(issue is None, "duplicate A call issue")
                    offered_at_issue = int.from_bytes(physical(remote,
                        children["A"]["ipc_frame"] + FIRST_EXTRA_CAP_WORD * 8, 8),
                        "little")
                    issue = dict(pc=pc, registers=[regs[0], regs[1], regs[2], regs[7]],
                                 offered_cptr=offered_at_issue)
                    active.remove(pc)
                elif pc == s_symbols["protected"] and tcb == children["service"]["tcb"]:
                    channel, tag = regs[:2]
                    role = {3: "A", 4: "B"}.get(channel)
                    require(role and role not in {item["role"] for item in ingress},
                            "duplicate or unknown service ingress")
                    ipc = int.from_bytes(remote.read(0x201000, 8), "little")
                    require(ipc == 0xfffffff000, "service IPC pointer changed")
                    request = int.from_bytes(remote.read(ipc + 8, 8), "little")
                    cap_word = int.from_bytes(
                        remote.read(ipc + FIRST_EXTRA_CAP_WORD * 8, 8), "little")
                    link = Walker(lambda addr, size: physical(remote, addr, size)).words(
                        reply_pa, 3)
                    require(link == (PPTR_BASE + children[role]["tcb"], 0, 0),
                            "reply object targets wrong caller")
                    ingress.append(dict(role=role, channel=channel, tag=tag,
                                        word=request, caps_or_badges_0=cap_word,
                                        reply_link=list(link)))
                    if len(ingress) == 2:
                        active.remove(pc)
                elif pc == a_symbols["M5_TRANSFER_DONE"] and tcb == children["A"]["tcb"]:
                    returns.add("A")
                    active.remove(pc)
                elif pc == B_DONE and tcb == children["B"]["tcb"]:
                    returns.add("B")
                    active.remove(pc)
                if pc in active:
                    remote.stop("s")
                    remote.ok(f"Z1,{pc:x},4")
                if not active:
                    break
            else:
                raise Mismatch("missing transfer call or return within 100 stops")
            require(returns == {"A", "B"} and len(ingress) == 2 and issue,
                    "missing call issue, client return or service ingress")
            a_pa = frame(children, "A", a_symbols["M5_TRANSFER_RESULTS"])
            b_pa = frame(children, "B", b_symbols["M5_RESULTS"])
            count_pa = frame(children, "service", s_symbols["M5_TRACE_COUNT"])
            trace_pa = frame(children, "service", s_symbols["M5_SERVICE_TRACE"])
            require(len({a_pa >> 12, b_pa >> 12, trace_pa >> 12,
                         snapshot["store_frame"] >> 12}) == 4,
                    "result or store frame aliases")
            client_words = list(struct.unpack("<8Q", physical(remote, a_pa, 64)))
            peer_words = list(struct.unpack("<16Q", physical(remote, b_pa, 128)))
            count = int.from_bytes(physical(remote, count_pa, 8), "little")
            require(count == 2, "service trace count differs")
            trace_words = struct.unpack("<16Q", physical(remote, trace_pa, 128))
            offered = int.from_bytes(physical(remote,
                children["A"]["ipc_frame"] + FIRST_EXTRA_CAP_WORD * 8, 8), "little")
            after = {role: entry_authority(remote, snapshot, role)
                     for role in ("A", "B", "service", "monitor")}
            return dict(issue=issue, ingress=ingress, returns=sorted(returns),
                        client=client_words, peer=peer_words,
                        trace=[list(trace_words[i:i + 8]) for i in (0, 8)],
                        trace_count=count, offered_cptr=offered,
                        authority_after_call=after,
                        qemu_command=qemu_command(qemu_sha))
        finally:
            vm.kill()


def validate(result, snapshot):
    """A real non-endpoint cap was offered; the delivered tag is normalized."""
    children = snapshot["children"]
    a, service = children["A"], children["service"]
    require(a["leaf"][1] == dict(type="notification",
                pa=a["bound_notification"], badge=0, rights=["receive"]),
            "offered CPtr 1 is not A's installed notification cap")
    require(a["leaf"][75]["type"] == "endpoint"
            and a["leaf"][75]["pa"] != a["leaf"][1]["pa"]
            and a["leaf"][75]["rights"] == ["send", "grant_reply"],
            "invoked endpoint is not distinct and no-Grant")
    require(set(service["leaf"]) == {1, 3, 4},
            "service has an unexpected receive CNode or other cap")
    require(result["offered_cptr"] == 1, "A did not offer CPtr 1")
    require(result["issue"] == dict(pc=A_ISSUE,
                                    registers=[75, REQUEST_TAG | (1 << 7), 0, NONE],
                                    offered_cptr=1),
            "raw A syscall registers or offered cap differ")
    require(result["authority_after_call"] == dict.fromkeys(
        ("A", "B", "service", "monitor"), True),
        "post-call installed authority changed")
    require(result["returns"] == ["A", "B"], "missing client completion")
    require(result["client"] == [2, 75, REQUEST_TAG | (1 << 7), 1,
                                  RESPONSE_TAG, 2, 11, NONE],
            "A0 raw request or returned Value(11) differs")
    require(result["peer"] == [2, 1, RESPONSE_TAG, 2, 22] + [NONE] * 11,
            "B0 peer response differs")
    require(len(result["ingress"]) == 2,
            "missing or excess service ingress")
    by_role = {item["role"]: item for item in result["ingress"]}
    require(set(by_role) == {"A", "B"}, "service ingress role missing")
    for role, channel, word in (("A", 3, 0), ("B", 4, 1)):
        item = by_role[role]
        require(item["channel"] == channel and item["tag"] == REQUEST_TAG
                and item["word"] == word
                and item["caps_or_badges_0"] == 0
                and item["reply_link"] == [PPTR_BASE + children[role]["tcb"], 0, 0],
                f"{role}: delivered tag, cap word, request or reply target differs")
    rows = {row[0]: row for row in result["trace"]}
    require(rows == {3: [3, REQUEST_TAG, 0, 0, 0, 1, 2, 11],
                     4: [4, REQUEST_TAG, 1, 1, 1, 1, 2, 22]},
            "service read trace differs")
    return "DISTINCT OFFERED NOTIFICATION; NO GRANT; DELIVERED TAG NORMALIZED"
