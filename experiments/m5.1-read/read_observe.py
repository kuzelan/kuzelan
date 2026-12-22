"""Read installed authority and A0/B0/A2 on the exact M5.1 loader."""

from hashlib import sha256
import json
from pathlib import Path
import socket
import struct
import subprocess
import time

from policy import Mismatch, require
from observe import (PPTR_BASE, Remote, Walker, breakpoint, capture, current,
                     inject_resume_failure, installed, qemu_command)

ROLES = {"A": "A.elf", "B": "B.elf", "service": "service.elf",
         "monitor": "monitor.elf"}
REQUEST_TAG = (0x4b5 << 12) | 1
RESPONSE_TAG = (0x4b6 << 12) | 2
PROTECTED = 0x200054  # pinned service ELF symbol
A_DONE = 0x2000ec  # pinned A ELF init return
TRACE_VA = 0x201008  # pinned M5_RESULTS and M5_SERVICE_TRACE symbols
TRACE_COUNT_VA = 0x201488  # pinned M5_TRACE_COUNT symbol


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def history(directory, qemu_sha, baseline, priorities):
    command = qemu_command(qemu_sha)
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 30
            remote.stop("?")
            breakpoint(remote, 0x220d88)
            snapshot = installed(remote, priorities=priorities)
            require(snapshot == baseline, "read image setup differs from authority snapshot")
            frames = {}
            for role in ("A", "B", "service"):
                page = snapshot["children"][role]["space"].get(0x201000)
                require(page is not None and page["rights"] == ["read", "write"],
                        f"{role}: missing trace data frame")
                frames[role] = page["pa"]
            require(len(set(frames.values())) == 3
                    and snapshot["store_frame"] not in frames.values(),
                    "trace or store frame alias")
            reply = snapshot["children"]["service"]["leaf"][4]["pa"]
            calls = []
            other_stops = []
            for _ in range(12):
                regs = breakpoint(remote, PROTECTED)
                tcb = current(remote)
                if tcb == snapshot["children"]["service"]["tcb"]:
                    channel, tag = regs[:2]
                    require(channel in (3, 4), "unknown channel in read history")
                    ipc = int.from_bytes(remote.read(0x201000, 8), "little")
                    require(ipc == 0xfffffff000, "service IPC pointer changed")
                    word = int.from_bytes(remote.read(ipc + 8, 8), "little")
                    remote.ok("Qqemu.PhyMemMode:1")
                    link = Walker(remote.read).words(reply, 3)
                    remote.ok("Qqemu.PhyMemMode:0")
                    caller = "A" if channel == 3 else "B"
                    require(link == (PPTR_BASE + snapshot["children"][caller]["tcb"], 0, 0),
                            "kernel reply object points to another invoker")
                    calls.append(dict(channel=channel, raw_tag=tag, word=word,
                                      service_tcb=tcb, reply_to=caller, reply_object=link))
                else:
                    other_stops.append(tcb)
                remote.stop("s")
                if len(calls) == 3:
                    break
            require([(c["channel"], c["raw_tag"], c["word"], c["reply_to"]) for c in calls]
                    == [(3, REQUEST_TAG, 0, "A"), (4, REQUEST_TAG, 1, "B"),
                        (3, REQUEST_TAG, 512, "A")],
                    "A0/B0/A2 service ingress differs")
            for _ in range(12):
                regs = breakpoint(remote, A_DONE)
                tcb = current(remote)
                if tcb == snapshot["children"]["A"]["tcb"]:
                    break
                remote.stop("s")
            else:
                raise Mismatch("A2 return not observed")
            remote.ok("Qqemu.PhyMemMode:1")
            a = struct.unpack("<16Q", remote.read(frames["A"] + 8, 16 * 8))
            b = struct.unpack("<16Q", remote.read(frames["B"] + 8, 16 * 8))
            count = Walker(remote.read).words(frames["service"] + (TRACE_COUNT_VA - 0x201000))[0]
            require(count == 3, "service trace count differs")
            trace = struct.unpack("<24Q", remote.read(frames["service"] + 8, 24 * 8))
            store_hash = sha256(remote.read(snapshot["store_frame"], 48)).hexdigest()
            remote.ok("Qqemu.PhyMemMode:0")
            require(a[:5] == (2, 0, RESPONSE_TAG, 2, 11)
                    and a[8:13] == (2, 512, RESPONSE_TAG, 1, 0)
                    and b[:5] == (2, 1, RESPONSE_TAG, 2, 22),
                    "client reply buffer differs from M1 history")
            none = 2**64 - 1
            require(all(a[i] == none for i in (5, 6, 7, 13, 14, 15))
                    and all(b[i] == none for i in range(5, 16)),
                    "unexpected client trace write")
            rows = [trace[i:i + 8] for i in (0, 8, 16)]
            require(rows == [(3, REQUEST_TAG, 0, 0, 0, 1, 2, 11),
                             (4, REQUEST_TAG, 1, 1, 1, 1, 2, 22),
                             (3, REQUEST_TAG, 512, 0, 512, 1, 1, 0)],
                    "service grant, policy or result trace differs")
            return dict(command=command, ingress=calls, other_stops=other_stops,
                        client_A=list(a), client_B=list(b), service_trace=rows,
                        service_trace_count=count, store_prefix_sha256=store_hash,
                        a_done_pc=regs[32], a_done_tcb=tcb)
        finally:
            vm.kill()


def observe(evidence, sources, pins, priorities):
    evidence = Path(evidence)
    record_path = evidence / "record.json"
    record = json.loads(record_path.read_text())
    require(record["sources"] == sources, "M5.1 sources changed before observation")
    require(record["artifacts"]["clean"]["loader.img"] == pins["loader.img"]
            and record["artifacts"]["clean"]["capdl.json"] == pins["capdl.json"],
            "wrong M5.1 clean record")
    require(sha(evidence / "kernel.elf") == record["kernel"],
            "source-built kernel changed before observation")
    for name, artifacts in record["artifacts"].items():
        require(all(sha(evidence / name / file) == digest
                    for file, digest in artifacts.items()),
                f"{name}: image changed before observation")
        require(sha(evidence / name / "initialiser.elf") == record["initialiser"]
                and sha(evidence / name / "monitor.elf") == record["monitor"],
                f"{name}: initialiser or monitor changed before observation")
    qemu_sha = record["m40"]["qemu"]
    clean = evidence / "clean"
    baseline = capture(clean, qemu_sha, priorities, ROLES)
    failures = [inject_resume_failure(clean, qemu_sha, i,
                                      baseline["installed"], priorities)
                for i in range(4)]
    controls = {}
    for name, marker in (("notify", "unintended installed CSpace authority"),
                         ("mapped", "forbidden installed store frame alias")):
        try:
            capture(evidence / name, qemu_sha, priorities, ROLES)
        except Mismatch as exc:
            require(marker in str(exc), f"{name}: wrong installed rejection: {exc}")
            controls[name] = str(exc)
        else:
            raise Mismatch(f"{name}: installed control accepted")
    restored = capture(evidence / "restored", qemu_sha, priorities, ROLES)
    require(restored["installed"] == baseline["installed"]
            and {entry["role"] for entry in restored["entries"]}
            == {entry["role"] for entry in baseline["entries"]},
            "restored M5.1 authority or entries differ")
    reads = history(clean, qemu_sha, baseline["installed"], priorities)
    require(record["sources"] == sources
            and sha(evidence / "kernel.elf") == record["kernel"]
            and all(sha(evidence / name / file) == digest
                    for name, artifacts in record["artifacts"].items()
                    for file, digest in artifacts.items())
            and all(sha(evidence / name / "initialiser.elf") == record["initialiser"]
                    and sha(evidence / name / "monitor.elf") == record["monitor"]
                    for name in record["artifacts"]),
            "source or image changed during M5.1 observation")
    result = dict(record_sha256=sha(record_path), clean=baseline,
                  resume_failures=failures, controls=controls,
                  restored=dict(entries=restored["entries"]), history=reads,
                  status="LOCAL OBSERVATION; M5.1 ACCEPTANCE OPEN")
    (evidence / "observe.json").write_text(json.dumps(result, indent=2) + "\n")
    print("M5.1 ingress", [(c["channel"], c["word"], c["reply_to"])
                           for c in reads["ingress"]])
    print("M5.1 results", reads["client_A"][:5], reads["client_B"][:5],
          reads["client_A"][8:13])
    print("M5.1 installed controls", controls)
    print("PASS M5.1 local read observation; acceptance and independent review OPEN")
