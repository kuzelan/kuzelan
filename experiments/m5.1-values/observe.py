"""Observe present A2 boundary values through the pinned M5.1 IPC path."""

from hashlib import sha256
import json
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "m5.0-layout"))
sys.path.insert(0, str(HERE.parent / "m5.1-read"))
M50O = runpy.run_path(str(HERE.parent / "m5.0-layout/observe.py"))
M50R = runpy.run_path(str(HERE.parent / "m5.0-layout/run.py"))
M51 = runpy.run_path(str(HERE.parent / "m5.1-read/run.py"))
M51O = runpy.run_path(str(HERE.parent / "m5.1-read/read_observe.py"))
MVALUES = runpy.run_path(str(HERE / "run.py"))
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
ROLES = M51O["ROLES"]
REQUEST_TAG = M51O["REQUEST_TAG"]
RESPONSE_TAG = M51O["RESPONSE_TAG"]
NONE = 2**64 - 1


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
    require(set(found) == set(names), f"missing ELF symbols {set(names) - set(found)}")
    return found


def expected_store(value):
    # The pinned target's Option<u32> occupies two little-endian u32 words.
    cells = ((1, 11), (1, 111), (1, value),
             (1, 22), (1, 222), (0, 0))
    return b"".join(struct.pack("<II", *cell) for cell in cells)


def frame(snapshot, role, va):
    page = snapshot["children"][role]["space"].get(va & ~0xfff)
    require(page is not None and page["rights"] == ["read", "write"],
            f"{role}: missing trace page")
    return page["pa"] + (va & 0xfff)


def history(directory, qemu_sha, baseline, value):
    service = symbols(directory / "service.elf",
                      ("protected", "M5_SERVICE_TRACE", "M5_TRACE_COUNT"))
    a_sym = symbols(directory / "A.elf", ("M5_RESULTS",))
    b_sym = symbols(directory / "B.elf", ("M5_RESULTS",))
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            M50O["breakpoint"](remote, 0x220d88)
            snapshot = installed(remote, priorities=M51["PRIORITIES"])
            require(snapshot == baseline, "value image setup differs from installed snapshot")
            frames = {role: frame(snapshot, role, sym["M5_RESULTS"])
                      for role, sym in (("A", a_sym), ("B", b_sym))}
            trace_addr = frame(snapshot, "service", service["M5_SERVICE_TRACE"])
            count_addr = frame(snapshot, "service", service["M5_TRACE_COUNT"])
            require(len({frames["A"] >> 12, frames["B"] >> 12,
                         trace_addr >> 12, snapshot["store_frame"] >> 12}) == 4,
                    "client, service or store frames alias")
            reply = snapshot["children"]["service"]["leaf"][4]["pa"]
            active = {0x200044, 0x2000c4, service["protected"], 0x2000ec}
            for pc in active:
                remote.ok(f"Z1,{pc:x},4")
            calls = []
            returned = []
            for _ in range(48):
                remote.stop("c")
                regs = core_registers(remote)
                pc, tcb = regs[32], current(remote)
                require(pc in active and regs[33] & 31 == 0,
                        "unexpected value-control debugger stop")
                remote.ok(f"z1,{pc:x},4")
                role = next((name for name, child in snapshot["children"].items()
                             if child["tcb"] == tcb), None)
                require(role is not None, "unknown task at protected-call stop")
                if role == "service" and pc == service["protected"]:
                    channel, tag = regs[:2]
                    require(channel in (3, 4), "unknown read channel")
                    ipc = int.from_bytes(remote.read(0x201000, 8), "little")
                    require(ipc == 0xfffffff000, "service IPC pointer changed")
                    word = int.from_bytes(remote.read(ipc + 8, 8), "little")
                    remote.ok("Qqemu.PhyMemMode:1")
                    link = Walker(remote.read).words(reply, 3)
                    remote.ok("Qqemu.PhyMemMode:0")
                    caller = "A" if channel == 3 else "B"
                    require(link == (PPTR_BASE + snapshot["children"][caller]["tcb"], 0, 0),
                            "kernel reply object points to another invoker")
                    calls.append(dict(channel=channel, delivered_tag=tag, word=word,
                                      service_tcb=tcb, reply_to=caller, reply_object=link))
                elif (role, pc) in (("A", 0x200044), ("B", 0x200044),
                                    ("A", 0x2000c4)):
                    returned.append(dict(role=role, pc=pc, tcb=tcb, reply=regs[1:4]))
                elif role == "A" and pc == 0x2000ec:
                    if len(calls) == 3 and len(returned) == 3:
                        break
                remote.stop("s")
                remote.ok(f"Z1,{pc:x},4")
            else:
                raise Mismatch("incomplete value-control IPC events")
            require([(c["channel"], c["delivered_tag"], c["word"], c["reply_to"])
                     for c in calls] == [(3, REQUEST_TAG, 0, "A"),
                                        (4, REQUEST_TAG, 1, "B"),
                                        (3, REQUEST_TAG, 512, "A")],
                    "A0/B0/A2 service ingress changed")
            require([(r["role"], r["pc"], r["reply"]) for r in returned] == [
                    ("A", 0x200044, (RESPONSE_TAG, 2, 11)),
                    ("B", 0x200044, (RESPONSE_TAG, 2, 22)),
                    ("A", 0x2000c4, (RESPONSE_TAG, 2, value))],
                    "client return register differs from Value contract")
            for call, result in zip(calls, returned):
                require(call["reply_to"] == result["role"]
                        and result["tcb"] == snapshot["children"][call["reply_to"]]["tcb"],
                        "call and reply used different TCBs")
                call["return_tcb"] = result["tcb"]
                call["reply"] = result["reply"]
            remote.ok("Qqemu.PhyMemMode:1")
            a = struct.unpack("<16Q", remote.read(frames["A"], 128))
            b = struct.unpack("<16Q", remote.read(frames["B"], 128))
            count = int.from_bytes(remote.read(count_addr, 8), "little")
            require(count == 3, "service trace count differs")
            trace = struct.unpack("<24Q", remote.read(trace_addr, 192))
            store_bytes = remote.read(snapshot["store_frame"], 48)
            remote.ok("Qqemu.PhyMemMode:0")
            require(store_bytes == expected_store(value), "present A2 store bytes differ")
            require(a[:5] == (2, 0, RESPONSE_TAG, 2, 11)
                    and a[8:13] == (2, 512, RESPONSE_TAG, 2, value)
                    and b[:5] == (2, 1, RESPONSE_TAG, 2, 22),
                    "client reply buffers differ")
            require(all(a[i] == NONE for i in (5, 6, 7, 13, 14, 15))
                    and all(b[i] == NONE for i in range(5, 16)),
                    "unexpected client trace write")
            rows = [trace[i:i + 8] for i in (0, 8, 16)]
            require(rows == [(3, REQUEST_TAG, 0, 0, 0, 1, 2, 11),
                             (4, REQUEST_TAG, 1, 1, 1, 1, 2, 22),
                             (3, REQUEST_TAG, 512, 0, 512, 1, 2, value)],
                    "service grant, policy or result trace differs")
            return dict(command=command, ingress=calls,
                        client_A=list(a), client_B=list(b), service_trace=rows,
                        store_prefix_sha256=sha256(store_bytes).hexdigest(),
                        service_symbols=service, a_done_tcb=tcb)
        finally:
            vm.kill()


def check_artifacts(directory, record):
    require(record["sources"] == MVALUES["sources"](M51),
            "M5.1 value-control source changed")
    require(record["base_loader"] == M51["PINS"]["loader.img"]
            and record["original_service_sha256"] == sha(HERE.parent / "m5.1-read/service.rs")
            and record["m1_core_sha256"] == M51["PINS"]["m1_core"],
            "changed original M5.1 or M1 input")
    for case, entry in record["cases"].items():
        require(case in MVALUES["VALUES"] and entry["value"] == MVALUES["VALUES"][case]
                and entry["generated_source_sha256"] ==
                sha256(MVALUES["variant_source"](entry["value"]).encode()).hexdigest()
                and entry["kernel_payload"]["sha256"] == MVALUES["KERNEL_PAYLOAD"],
                f"{case}: variant source or kernel payload changed")
        require((entry["generated_source_sha256"], entry["hashes"]["service.elf"],
                 entry["hashes"]["loader.img"], entry["hashes"]["capdl.json"])
                == MVALUES["PINS"][case], f"{case}: image differs from reviewed pins")
        require(all(sha(directory / case / name) == digest
                    for name, digest in entry["hashes"].items()),
                f"{case}: image bytes changed")
    require(set(record["cases"]) == set(MVALUES["VALUES"]), "missing value case")
    require(all(sha(directory / "restored" / name) == digest
                for name, digest in record["restored"].items()),
            "restored image bytes changed")
    require(record["restored"]["loader.img"] == M51["PINS"]["loader.img"]
            and record["restored"]["capdl.json"] == M51["PINS"]["capdl.json"]
            and record["restored"]["service.elf"] == M51["PINS"]["service.elf"],
            "restored image is not original M5.1")


def observe(directory):
    directory = Path(directory)
    record_path = directory / "record.json"
    record_sha = sha(record_path)
    record = json.loads(record_path.read_text())
    check_artifacts(directory, record)
    qemu_sha = record["m40"]["qemu"]
    output = {}
    for case, entry in record["cases"].items():
        path = directory / case
        live = capture(path, qemu_sha, M51["PRIORITIES"], ROLES)
        result = history(path, qemu_sha, live["installed"], entry["value"])
        output[case] = dict(installed=live["installed"], entries=live["entries"],
                            history=result)
        print(case, "A2 Value", entry["value"],
              "loader", entry["hashes"]["loader.img"])
    require(output["zero"]["installed"] == output["max"]["installed"],
            "value variants changed installed authority")
    restored = capture(directory / "restored", qemu_sha, M51["PRIORITIES"], ROLES)
    require(restored["installed"] == output["zero"]["installed"],
            "clean restoration changed installed authority")
    original = M51O["history"](directory / "restored", qemu_sha,
                               restored["installed"], M51["PRIORITIES"])
    check_artifacts(directory, record)
    require(sha(record_path) == record_sha, "record changed during observation")
    (directory / "observe.json").write_text(json.dumps(dict(
        record_sha256=record_sha, cases=output,
        restoration=dict(installed=restored["installed"], history=original),
        status="LOCAL IPC VALUE CONTROLS; M5.1 ACCEPTANCE OPEN"), indent=2) + "\n")
    print("restored A2 Missing", original["client_A"][8:13])
    print("PASS M5.1 present A2 value controls; acceptance remains open")
