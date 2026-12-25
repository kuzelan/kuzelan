# SPDX-FileCopyrightText: 2026 Kuzelan contributors
# SPDX-License-Identifier: BSD-2-Clause
"""Check client VSpace flush scope on the exact M5.1 shared-kernel image."""

import argparse
from hashlib import sha256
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
M53 = ROOT / "experiments/m5.3-enforcement"
sys.path.insert(0, str(M53))
import run as m53  # noqa: E402

INPUT_PP_SHA = "a0017967a5faa4f2512ad60243187b18caac58282f054ca19444c2dbf9473c10"
HEADER_SHA = "335d4e472067e914add598b60d1f7cf0dc029cd48f62f66656d6a88c54d8d9f9"
KERNEL_SHA = "7b06101bb35513b09444fe5d68a03593306b02b983d3a078b491661d2b46506f"
STORE_SHA = "d04d6e325ccc4b475b34590077f36d5ff1e9083d4e82d9b9285666fb840f6bab"
ERROR_TYPE_PA = 0x60027198
SYSCALL = bytes.fromhex("010000d4")
RET = bytes.fromhex("c0035fd6")
MAX_WORD = 2**64 - 1
ASID = {"A": 2, "B": 3}
DONE = {"A": m53.A_DONE, "B": 0x20006C}
REPLY = {"A": (m53.RESPONSE_TAG, 1, 0), "B": (m53.RESPONSE_TAG, 2, 22)}
TRACE_COUNT = {"A": 3, "B": 2}
FLUSH_LABEL = 39
MAP_LABEL = 44
CASES = {
    "own_page": (FLUSH_LABEL, 0x201000, 0x201008, 0xFFC0013060, 0),
    "store_unmapped": (FLUSH_LABEL, m53.STORE, m53.STORE + 8, 0xFFC00172F8, 0),
    "map_on_root": (MAP_LABEL, 0, 0, 0xFFC0016D04, 0x3000),
}
SOURCE_FILES = (
    HERE / "run.py", HERE / "trace.c", HERE / "test_vspace.py",
    M53 / "run.py", ROOT / "experiments/m5.0-layout/observe.py",
    ROOT / "experiments/m5.0-layout/policy.py",
    ROOT / "experiments/m5.1-read/read_observe.py",
    ROOT / "experiments/m3-permissions/installed.py",
    ROOT / "experiments/m3-permissions/observer.py",
    ROOT / "experiments/m3-permissions/cpu_profile.py",
    ROOT / "tools/verification/qemu_remote.py",
)


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources():
    result = {str(path.relative_to(ROOT)): sha(path) for path in SOURCE_FILES}
    result.update(m53.sources())
    return result


def matching_m40(record):
    matches = [p.parent for p in (ROOT / ".evidence/m40-build").glob("*/manifest.json")
               if sha(p) == record["m40"]["manifest"]]
    m53.require(len(matches) >= 1, "matching M4.0 source record missing")
    m40 = matches[0]
    pp = m40 / "restricted/kernel_all_pp.c"
    inv = json.loads((m40 / "restricted/invocations_all.json").read_text())
    m53.require(sha(pp) == INPUT_PP_SHA and
                inv["ARMVSpaceClean_Data"] == FLUSH_LABEL and
                inv["ARMPageTableMap"] == MAP_LABEL and
                all(token in pp.read_text() for token in (
                    "if (!pte_is_page_type(pte))", "return performVSpaceFlush(",
                    "case ARMVSpaceClean_Data:",
                    "current_syscall_error.type = seL4_IllegalOperation;")),
                "pinned VSpace source or invocation labels differ")
    return m40


def check_inputs(directory):
    record, observed, m51 = m53.check_record(directory)
    m53.require(record["kernel"] == KERNEL_SHA, "restricted kernel changed")
    m40 = matching_m40(record)
    snapshot = observed["clean"]["installed"]
    children = snapshot["children"]
    for role in ASID:
        child = children[role]
        leaf = child["leaf"]
        vspace = child["vspace"]
        m53.require(leaf["3"] == vspace and vspace["type"] == "vspace"
                    and vspace["asid"] == ASID[role]
                    and 0x201000 in {int(v) for v in child["space"]}
                    and m53.STORE not in {int(v) for v in child["space"]},
                    f"{role} VSpace root, ASID or mapped-page policy differs")
    m53.require(children["A"]["vspace"]["pa"] !=
                children["B"]["vspace"]["pa"] and
                children["service"]["space"][str(m53.STORE)]["pa"] ==
                snapshot["store_frame"],
                "shared root or missing service store mapping")
    return record, observed, m51, m40


def compile_plugin(output):
    header = Path("/opt/homebrew/include/qemu-plugin.h")
    m53.require(header.is_file() and sha(header) == HEADER_SHA,
                "pinned QEMU plugin header missing or changed")
    clang = subprocess.run(["clang", "--version"], check=True, timeout=10,
                           capture_output=True, text=True).stdout.splitlines()[0]
    glib = subprocess.run(["pkg-config", "--modversion", "glib-2.0"],
                          check=True, timeout=10, capture_output=True,
                          text=True).stdout.strip()
    m53.require(clang == "Apple clang version 21.0.0 (clang-2100.4.1.1)"
                and glib == "2.90.1", "QEMU plugin compiler or GLib changed")
    cmd = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-dynamiclib",
           "-fPIC", "-Wl,-undefined,dynamic_lookup", "-I/opt/homebrew/include",
           "-I/opt/homebrew/include/glib-2.0",
           "-I/opt/homebrew/lib/glib-2.0/include", "-o", str(output),
           str(HERE / "trace.c")]
    subprocess.run(cmd, check=True, timeout=30)
    return dict(command=cmd, plugin_sha256=sha(output), header_sha256=sha(header),
                clang=clang, glib=glib)


def parse_events(path, start_line, role, case, own_frame):
    label, start, end, decision, response = CASES[case]
    events = []
    for line in Path(path).read_text().splitlines()[start_line:]:
        fields = line.split(",")
        m53.require(len(fields) == 8 and fields[0] == "event" and fields[1] == "0",
                    f"malformed VSpace plugin event: {line}")
        events.append(dict(pc=int(fields[2], 16),
                           regs=tuple(int(value, 16) for value in fields[3:])))
    # GDB stops before the post-syscall user instruction's plugin callback.
    # The return PC and registers are checked directly at that stop.
    m53.require([event["pc"] for event in events] ==
                [DONE[role], decision],
                f"{role} {case}: missing, extra or out-of-order syscall branch")
    issue, branch = (event["regs"] for event in events)
    m53.require(issue == (3, (label << 12) | (0 if case == "map_on_root" else 2),
                          start, end, MAX_WORD),
                f"{role} {case}: plugin saw wrong invocation operands")
    if case == "own_page":
        m53.require(branch[:4] == (FLUSH_LABEL, (1 << 39) + own_frame,
                                    (1 << 39) + own_frame + 7, own_frame),
                    f"{role}: own-page flush did not target own physical frame")
    elif case == "store_unmapped":
        m53.require(branch[0] == 0, f"{role}: no-page branch disagrees")
    else:
        m53.require(branch[0] == 5, f"{role}: illegal-label branch disagrees")
    return events


def physical(remote, address, size):
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        return remote.read(address, size)
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def trial(directory, qemu_sha, baseline, priorities, role, case, plugin, evidence):
    label, start, end, decision, response = CASES[case]
    log = evidence / f"{role}-{case}.log"
    command = m53.qemu_command(qemu_sha) + [
        "-icount", "shift=0,align=off,sleep=off", "-plugin",
        f"{plugin},out={log},issue={DONE[role]:x},decision={decision:x},return={DONE[role]+4:x},flush={CASES['own_page'][3]:x}"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = m53.Remote(client)
            remote.deadline = time.monotonic() + 90
            remote.stop("?")
            m53.breakpoint(remote, 0x220D88)
            snapshot = m53.installed(remote, priorities=priorities)
            m53.require(json.loads(json.dumps(snapshot)) == baseline,
                        f"{role} {case}: installed authority changed at release")
            m53.check_intended(json.loads(json.dumps(snapshot)))
            child = snapshot["children"][role]
            other = snapshot["children"]["B" if role == "A" else "A"]
            m53.require(child["leaf"][3] == child["vspace"]
                        and child["vspace"]["asid"] == ASID[role]
                        and child["vspace"]["pa"] != other["vspace"]["pa"]
                        and 0x201000 in child["space"]
                        and m53.STORE not in child["space"],
                        f"{role}: live VSpace root or page inventory differs")
            for _ in range(48):
                regs = m53.breakpoint(remote, DONE[role])
                if m53.current(remote) == child["tcb"]:
                    break
                remote.stop("s")
            else:
                raise m53.Mismatch(f"{role} {case}: normal return missing")
            m53.require(regs[1:4] == REPLY[role]
                        and regs[33] & 31 == 0
                        and remote.read(DONE[role], 4) == RET,
                        f"{role} {case}: wrong normal read or patch point")
            m53.entry_authority(remote, snapshot, role)
            m53.require(m53.read_cpu(remote) == m53.EXPECTED,
                        f"{role} {case}: processor policy changed")
            service_frame = snapshot["children"]["service"]["space"][0x201000]["pa"]
            trace_before = int.from_bytes(physical(remote, service_frame + 0x488, 8), "little")
            store_before = sha256(physical(remote, snapshot["store_frame"], 48)).hexdigest()
            m53.require(trace_before == TRACE_COUNT[role] and store_before == STORE_SHA,
                        f"{role} {case}: normal history or store missing")
            before = len(log.read_text().splitlines())
            remote.ok(f"M{DONE[role]:x},4:{SYSCALL.hex()}")
            m53.require(remote.read(DONE[role], 4) == SYSCALL,
                        f"{role} {case}: syscall injection failed")
            tag = (label << 12) | (0 if case == "map_on_root" else 2)
            for register, value in enumerate((3, tag, start, end, 0, 0, 0, MAX_WORD)):
                remote.ok(f"P{register:x}=" + struct.pack("<Q", value).hex())
            request = m53.core_registers(remote)
            m53.require(request[:8] == (3, tag, start, end, 0, 0, 0, MAX_WORD)
                        and m53.current(remote) == child["tcb"],
                        f"{role} {case}: wrong actual call registers or task")
            returned = m53.breakpoint(remote, DONE[role] + 4)
            m53.require(m53.current(remote) == child["tcb"]
                        and returned[:4] == (0, response, start, end)
                        and returned[33] & 31 == 0,
                        f"{role} {case}: call did not return at next user instruction")
            events = parse_events(log, before, role, case,
                                  child["space"][0x201000]["pa"])
            if case == "map_on_root":
                error = int.from_bytes(physical(remote, ERROR_TYPE_PA, 8), "little")
                m53.require(error == 3, f"{role}: map label not IllegalOperation")
            else:
                error = None
            trace_after = int.from_bytes(physical(remote, service_frame + 0x488, 8), "little")
            store_after = sha256(physical(remote, snapshot["store_frame"], 48)).hexdigest()
            m53.require(trace_after == trace_before and store_after == store_before
                        and m53.read_cpu(remote) == m53.EXPECTED
                        and m53.sampled_authority(remote, snapshot)
                        == dict.fromkeys(m53.SWITCH_ROLES, True),
                        f"{role} {case}: call changed service or installed authority")
            result = dict(command=command, role=role, case=case,
                        request=list(request[:8]), returned=list(returned[:8]),
                        events=events, event_log_sha256=sha(log),
                        decision_pc=decision, kernel_error_type=error,
                        own_frame=child["space"][0x201000]["pa"],
                        vspace=child["vspace"], service_trace=trace_after,
                        store_sha256=store_after,
                        result=("own-page kernel flush" if case == "own_page" else
                                "unmapped store no-op" if case == "store_unmapped" else
                                "root map label IllegalOperation"))
            return result, snapshot
        finally:
            vm.kill()


def run(directory):
    before = sources()
    record, observed, m51, m40 = check_inputs(directory)
    evidence_root = ROOT / ".evidence/m53-vspace"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    plugin = evidence / "trace.dylib"
    compiler = compile_plugin(plugin)
    baseline = observed["clean"]["installed"]
    reader = runpy.run_path(str(ROOT / "experiments/m5.1-read/read_observe.py"))
    trials = {}
    restorations = {}
    for role in ("A", "B"):
        for case in CASES:
            key = f"{role}_{case}"
            trials[key], fresh_snapshot = trial(
                directory / "clean", record["m40"]["qemu"], baseline,
                m51["PRIORITIES"], role, case, plugin, evidence)
            restored = reader["history"](directory / "restored", record["m40"]["qemu"],
                                         fresh_snapshot, m51["PRIORITIES"])
            m53.require(json.loads(json.dumps(restored)) == observed["history"],
                        f"{key}: restored A0/B0/A2 history differs")
            restorations[key] = sha256(json.dumps(restored, sort_keys=True).encode()).hexdigest()
            m53.require(sources() == before, "VSpace source changed during trial")
    again, again_observed, _, again_m40 = check_inputs(directory)
    m53.require(again == record and again_observed == observed and again_m40 == m40,
                "VSpace input image changed during trials")
    result = dict(sources=before, m51_record_sha256=sha(directory / "record.json"),
                  m51_observe_sha256=sha(directory / "observe.json"),
                  m40_manifest_sha256=record["m40"]["manifest"],
                  preprocessed_kernel_sha256=INPUT_PP_SHA,
                  kernel_sha256=record["kernel"],
                  clean_loader_sha256=record["artifacts"]["clean"]["loader.img"],
                  restored_loader_sha256=record["artifacts"]["restored"]["loader.img"],
                  compiler=compiler, trials=trials, restored_histories=restorations,
                  status="LOCAL OWN-PAGE FLUSH, UNMAPPED STORE NO-OP AND ROOT MAP REJECTION; M5.3 OPEN")
    output = evidence / "result.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print("PASS M5.3 VSpace own-page, store no-op, map rejection and restoration")
    print("Evidence", output)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--record", required=True, type=Path)
    args = parser.parse_args()
    directory = args.record.resolve()
    if args.action == "check":
        check_inputs(directory)
        print("PASS M5.3 VSpace exact-image and source pins; live trials not run")
    else:
        run(directory)


if __name__ == "__main__":
    try:
        main()
    except (m53.Mismatch, OSError, ValueError, KeyError, TypeError,
            subprocess.CalledProcessError) as exc:
        sys.exit(f"FAIL M5.3 VSpace: {exc}")
