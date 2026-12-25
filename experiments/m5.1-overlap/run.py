"""Observe exact M5.1 syscall issue, service receipt and client return state.

The clean run uses the pinned M5.1 loader. Disposable priority and XML-order
controls challenge overlapping calls and reversed completion.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M50 = ROOT / "experiments/m5.0-layout"
M51 = ROOT / "experiments/m5.1-read"
M2 = ROOT / "experiments/m2-microkit-boot"
sys.path[:0] = [str(M50), str(M51)]
from policy import Mismatch, inspect, require  # noqa: E402
from observe import (PPTR_BASE, Remote, Walker, capture, core_registers, current,
                     installed, qemu_command)  # noqa: E402

ISSUE_FIRST = 0x200040
ISSUE_B_PRE = 0x20003c  # B's final non-syscall instruction before 0x200040.
ISSUE_A2 = 0x2000c0
RETURN_FIRST = 0x200044
RETURN_A2 = 0x2000c4
SERVICE_RECEIPT = 0x200054
A_DONE = 0x2000ec
REQUEST_TAG = (0x4b5 << 12) | 1
RESPONSE_TAG = (0x4b6 << 12) | 2
ROLES = {"A": "A.elf", "B": "B.elf", "service": "service.elf",
         "monitor": "monitor.elf"}
PRIORITIES = {"A": 2, "B": 1, "service": 3}
B_FIRST_PRIORITIES = {"A": 1, "B": 2, "service": 3}
EXPECTED = {("A", 0): (2, 11), ("B", 1): (2, 22), ("A", 512): (1, 0)}
STORE_HASH = "d04d6e325ccc4b475b34590077f36d5ff1e9083d4e82d9b9285666fb840f6bab"


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def validate_record(directory):
    """Reject stale source or any changed image before live observation."""
    directory = Path(directory).resolve()
    record_path = directory / "record.json"
    record = json.loads(record_path.read_text())
    m51 = runpy.run_path(str(M51 / "run.py"))
    require(record["sources"] == m51["sources"](), "M5.1 source identity changed")
    require(record["artifacts"]["clean"]["loader.img"] == m51["PINS"]["loader.img"],
            "M5.1 clean loader pin changed")
    require(sha(directory / "kernel.elf") == record["kernel"], "kernel bytes changed")
    for name, artifacts in record["artifacts"].items():
        require(all(sha(directory / name / file) == digest
                    for file, digest in artifacts.items()), f"{name}: image changed")
        require(sha(directory / name / "initialiser.elf") == record["initialiser"]
                and sha(directory / name / "monitor.elf") == record["monitor"],
                f"{name}: SDK runtime changed")
    require(record["artifacts"]["restored"]["loader.img"]
            == record["artifacts"]["clean"]["loader.img"],
            "restored image bytes differ")
    return record, sha(record_path), m51


def issue_event(role, pc, regs):
    require((role, pc) in (("A", ISSUE_FIRST), ("B", ISSUE_FIRST),
                           ("A", ISSUE_A2)), "wrong client issue stop")
    word = 512 if pc == ISSUE_A2 else 1 if role == "B" else 0
    require(regs[:8] == (75, REQUEST_TAG, word, 0, 0, 0, 0, (1 << 64) - 1),
            f"{role}: wrong actual issue registers")
    return dict(kind="issue", role=role, pc=pc, cap=regs[0], tag=regs[1],
                word=regs[2], mr1_to_mr3=list(regs[3:6]), reply_register=regs[6],
                syscall=regs[7])


def receipt_event(remote, snapshot, regs, tcb):
    channel, tag = regs[:2]
    require(channel in (3, 4), "unknown service channel")
    role = "A" if channel == 3 else "B"
    ipc = int.from_bytes(remote.read(0x201000, 8), "little")
    require(ipc == 0xfffffff000, "service IPC pointer changed")
    word = int.from_bytes(remote.read(ipc + 8, 8), "little")
    reply = snapshot["children"]["service"]["leaf"][4]["pa"]
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        link = Walker(remote.read).words(reply, 3)
    finally:
        remote.ok("Qqemu.PhyMemMode:0")
    require(link == (PPTR_BASE + snapshot["children"][role]["tcb"], 0, 0),
            "reply object points to another invoker")
    require(tag == REQUEST_TAG, "wrong delivered request tag")
    return dict(kind="receipt", role=role, pc=SERVICE_RECEIPT, tcb=tcb,
                channel=channel, tag=tag, word=word, reply_object=list(link))


def return_event(role, pc, regs):
    require((role, pc) in (("A", RETURN_FIRST), ("B", RETURN_FIRST),
                           ("A", RETURN_A2)), "wrong client return stop")
    return dict(kind="return", role=role, pc=pc, reply=list(regs[1:4]))


def check_events(events, *, expected_completed, expect_simultaneous=False):
    pending = {}
    completed = []
    first_receipt = None
    for index, event in enumerate(events):
        kind, role = event["kind"], event["role"]
        if kind == "issue":
            require(role not in pending, f"{role}: issued a second pending call")
            pending[role] = dict(word=event["word"], received=False)
        elif kind == "receipt":
            require(role in pending and not pending[role]["received"]
                    and pending[role]["word"] == event["word"],
                    "service receipt lacks matching client issue")
            pending[role]["received"] = True
            if first_receipt is None:
                first_receipt = index
        elif kind == "return":
            require(role in pending and pending[role]["received"],
                    "client return lacks matching service receipt")
            word = pending.pop(role)["word"]
            require((role, word) in EXPECTED
                    and event["reply"] == [RESPONSE_TAG, *EXPECTED[(role, word)]],
                    "wrong client return")
            completed.append((role, word))
    require(not pending and len(completed) == 3 and set(completed) == set(EXPECTED),
            "incomplete A0/B0/A2 history")
    require(first_receipt is not None, "no service receipt")
    simultaneous = {event["role"] for event in events[:first_receipt]
                    if event["kind"] == "issue"} == {"A", "B"}
    if expect_simultaneous:
        require(simultaneous, "both calls were not pending before first service receipt")
    require(completed == expected_completed,
            f"unexpected completed request order: {completed}; expected {expected_completed}; "
            f"events {[(e['kind'], e['role']) for e in events]}")
    return dict(completed=[list(item) for item in completed],
                simultaneous_before_first_receipt=simultaneous,
                first_receipt_index=first_receipt)


def trace(directory, qemu_sha, baseline, priorities, *, expected_completed,
          expect_simultaneous=False):
    command = qemu_command(qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 120
            remote.stop("?")
            remote.ok("Z1,220d88,4")
            remote.stop("c")
            remote.ok("z1,220d88,4")
            snapshot = installed(remote, priorities=priorities)
            require(snapshot == baseline, "installed authority changed before reads")
            pcs = {ISSUE_FIRST, ISSUE_B_PRE, ISSUE_A2, RETURN_FIRST, RETURN_A2,
                   SERVICE_RECEIPT, A_DONE}
            for pc in pcs:
                remote.ok(f"Z1,{pc:x},4")
            events = []
            seen_done = False
            stopped_at_event = False
            for _ in range(256):
                if not stopped_at_event:
                    remote.stop("c")
                regs = core_registers(remote)
                pc, tcb = regs[32], current(remote)
                require(pc in pcs and regs[33] & 31 == 0,
                        "unexpected user breakpoint")
                remote.ok(f"z1,{pc:x},4")
                role = next((name for name, child in snapshot["children"].items()
                             if child["tcb"] == tcb), None)
                require(role is not None, "unknown task at protected-call stop")
                single_use = False
                if (role, pc) in (("A", ISSUE_FIRST), ("A", ISSUE_A2)):
                    require(remote.read(pc, 4) == b"\x01\x00\x00\xd4",
                            "issue PC is not svc #0")
                    events.append(issue_event(role, pc, regs))
                    single_use = True
                elif role == "B" and pc == ISSUE_B_PRE:
                    require(remote.read(pc + 4, 4) == b"\x01\x00\x00\xd4",
                            "B pre-issue is not followed by svc #0")
                    remote.stop("s")
                    regs = core_registers(remote)
                    require(regs[32] == ISSUE_FIRST and current(remote) == tcb,
                            "B syscall issue not reached after pre-issue")
                    events.append(issue_event("B", ISSUE_FIRST, regs))
                    single_use = True
                elif role == "service" and pc == SERVICE_RECEIPT:
                    events.append(receipt_event(remote, snapshot, regs, tcb))
                elif (role, pc) in (("A", RETURN_FIRST), ("B", RETURN_FIRST),
                                    ("A", RETURN_A2)):
                    events.append(return_event(role, pc, regs))
                elif role == "A" and pc == A_DONE:
                    seen_done = True
                # A syscall step can stop in another user at a watched PC.
                # Inspect that stop on the next iteration instead of silently
                # continuing through a receipt or return event.
                remote.stop("s")
                stepped = core_registers(remote)
                stopped_at_event = stepped[32] in pcs and stepped[33] & 31 == 0
                if not single_use:
                    remote.ok(f"Z1,{pc:x},4")
                else:
                    pcs.remove(pc)
                if seen_done and len([e for e in events if e["kind"] == "return"]) == 3:
                    break
            else:
                raise Mismatch("incomplete issue/receipt/return trace: "
                               + repr([(e["kind"], e["role"],
                                        e.get("word")) for e in events[:20]])
                               + f" (total {len(events)})")
            ordering = check_events(events, expected_completed=expected_completed,
                                    expect_simultaneous=expect_simultaneous)
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                frames = {role: snapshot["children"][role]["space"][0x201000]["pa"]
                          for role in ("A", "B", "service")}
                require(len(set(frames.values())) == 3
                        and snapshot["store_frame"] not in frames.values(),
                        "trace or store frame alias")
                a = struct.unpack("<16Q", remote.read(frames["A"] + 8, 128))
                b = struct.unpack("<16Q", remote.read(frames["B"] + 8, 128))
                count = Walker(remote.read).words(frames["service"] + 0x488)[0]
                rows = struct.unpack("<24Q", remote.read(frames["service"] + 8, 192))
                store_hash = sha256(remote.read(snapshot["store_frame"], 48)).hexdigest()
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            require(count == 3 and store_hash == STORE_HASH,
                    "service trace count or store changed")
            require(a[:5] == (2, 0, RESPONSE_TAG, 2, 11)
                    and a[8:13] == (2, 512, RESPONSE_TAG, 1, 0)
                    and b[:5] == (2, 1, RESPONSE_TAG, 2, 22),
                    "client return buffers differ")
            actual = [tuple(rows[i:i + 8]) for i in (0, 8, 16)]
            expected = {(3, REQUEST_TAG, 0, 0, 0, 1, 2, 11),
                        (4, REQUEST_TAG, 1, 1, 1, 1, 2, 22),
                        (3, REQUEST_TAG, 512, 0, 512, 1, 1, 0)}
            require(set(actual) == expected, "service policy trace differs")
            return dict(command=command, events=events, ordering=ordering,
                        client_A=list(a), client_B=list(b), service_trace=actual,
                        store_prefix_sha256=store_hash,
                        installed=snapshot)
        finally:
            vm.kill()


def build_variants(record, source, m40_path, evidence, sdk_archive=None):
    """Build priority and XML-order variants from the pinned SDK."""
    m40_path = Path(m40_path).resolve()
    require(sha(m40_path / "manifest.json") == record["m40"]["manifest"]
            and sha(m40_path / "probe.json") == record["m40"]["probe"],
            "wrong M4.0 source-build record")
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    m50 = runpy.run_path(str(M50 / "run.py"))
    m51 = runpy.run_path(str(M51 / "run.py"))
    m51["check_m40"](m40_path, m40)
    m2 = runpy.run_path(str(M2 / "run.py"))
    archive = Path(sdk_archive).resolve() if sdk_archive else m2["ARCHIVE"]
    require(sha(archive) == record["sdk_archive"], "SDK archive changed")
    xml = (source / "clean/system.xml").read_text()
    changed = (xml.replace('name="A" priority="2"', 'name="A" priority="1"')
               .replace('name="B" priority="1"', 'name="B" priority="2"'))
    require(changed != xml and changed.count('priority="3"') == 1
            and changed.count('priority="2"') == 1
            and changed.count('priority="1"') == 1,
            "priority-only control not applied exactly")
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        work = Path(tmp)
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(work),
                        "microkit-sdk-2.4.0/bin/microkit",
                        "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
                        "microkit-sdk-2.4.0/VERSION"], check=True, timeout=60)
        sdk = work / "microkit-sdk-2.4.0"
        board = sdk / "board/qemu_virt_aarch64/release"
        require(sha(sdk / "bin/microkit") == record["builder"],
                "Microkit builder changed")
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            shutil.copyfile(m40_path / "restricted" / name, board / target)
            require(sha(board / target) == m40["DISABLED"][name],
                    f"wrong packaged {target}")
        require(sha(board / "elf/initialiser.elf") == record["initialiser"]
                and sha(board / "elf/monitor.elf") == record["monitor"],
                "SDK runtime changed")
        for role in ("A.elf", "B.elf", "service.elf"):
            shutil.copyfile(source / "clean" / role, work / role)
        invalid_xml = (xml.replace('name="A" priority="2"', 'name="A" priority="3"')
                       .replace('name="B" priority="1"', 'name="B" priority="2"')
                       .replace('name="service" priority="3"', 'name="service" priority="1"'))
        require(invalid_xml != xml, "invalid receiver-priority control missing")
        try:
            m51["build_image"](m2, sdk, work, "invalid_receiver", invalid_xml)
        except subprocess.CalledProcessError as exc:
            rejection = (exc.stderr or "").strip()
            require("PPCs must be to protection domains of strictly higher priorities"
                    in rejection, f"wrong invalid-priority rejection: {rejection[-300:]}")
        else:
            raise Mismatch("lower-priority protected-call receiver was accepted")
        a_at = changed.index('  <protection_domain name="A"')
        b_at = changed.index('  <protection_domain name="B"')
        service_at = changed.index('  <protection_domain name="service"')
        require(a_at < b_at < service_at, "unexpected XML PD order")
        launch_order_xml = (changed[:a_at] + changed[b_at:service_at]
                            + changed[a_at:b_at] + changed[service_at:])
        variants = {}
        for name, variant_xml in (("overlap", changed),
                                  ("launch_order", launch_order_xml)):
            try:
                image, spec = m51["build_image"](m2, sdk, work, name, variant_xml)
            except subprocess.CalledProcessError as exc:
                raise Mismatch(f"Microkit {name} build failed: {(exc.stderr or '')[-2000:]}") from exc
            generated = inspect(spec, B_FIRST_PRIORITIES)
            payload = m50["kernel_payload"]((board / "elf/sel4.elf").read_bytes(),
                                            (image / "loader.img").read_bytes())
            require(payload["sha256"] == record["kernel_payload"]["sha256"],
                    f"{name}: pinned kernel bytes missing from loader")
            m51["save_image"](image, evidence / name, board)
            require(all(sha(evidence / name / role) == record["artifacts"]["clean"][role]
                        for role in ("A.elf", "B.elf", "service.elf")),
                    f"{name}: role ELF changed")
            variants[name] = dict(xml_sha256=sha(evidence / name / "system.xml"),
                                  loader_sha256=sha(evidence / name / "loader.img"),
                                  capdl_sha256=sha(evidence / name / "capdl.json"),
                                  kernel_payload_sha256=payload["sha256"],
                                  generated=generated)
    return variants, rejection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "observe", "all"))
    parser.add_argument("--record", help="fresh pinned M5.1 evidence directory")
    parser.add_argument("--m40", help="M4.0 source-build record for all")
    parser.add_argument("--sdk-archive", help="pinned local Microkit SDK archive")
    args = parser.parse_args()
    if args.action == "check":
        require(issue_event("A", ISSUE_FIRST,
                            (75, REQUEST_TAG, 0, 0, 0, 0, 0, (1 << 64) - 1))["word"] == 0,
                "issue decoding control failed")
        try:
            issue_event("A", ISSUE_FIRST, (75, REQUEST_TAG, 1, 0, 0, 0, 0, (1 << 64) - 1))
        except Mismatch:
            pass
        else:
            raise Mismatch("wrong request word control accepted")
        print("PASS M5.1 issue decoding controls")
        return
    require(args.record is not None, "--record required")
    source = Path(args.record).resolve()
    runner_digest = sha(__file__)
    record, source_digest, _ = validate_record(source)
    if args.action == "all":
        require(args.m40 is not None, "--m40 required for B-first control")
    evidence_root = ROOT / ".evidence/m51-overlap"
    evidence_root.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=evidence_root))
    qemu_sha = record["m40"]["qemu"]
    clean = capture(source / "clean", qemu_sha, PRIORITIES, ROLES)
    restored = capture(source / "restored", qemu_sha, PRIORITIES, ROLES)
    require(clean["installed"] == restored["installed"],
            "restored authority differs")
    baseline_order = [("A", 0), ("B", 1), ("A", 512)]
    clean_trace = trace(source / "clean", qemu_sha, clean["installed"], PRIORITIES,
                        expected_completed=baseline_order)
    restored_trace = trace(source / "restored", qemu_sha, restored["installed"], PRIORITIES,
                           expected_completed=baseline_order)
    require(clean_trace["events"] == restored_trace["events"]
            and clean_trace["client_A"] == restored_trace["client_A"]
            and clean_trace["client_B"] == restored_trace["client_B"],
            "restored issue/receipt/return trace differs")
    result = dict(runner_sha256=runner_digest,
                  base_record_sha256=source_digest, source_loader_sha256=sha(source / "clean/loader.img"),
                  clean=clean_trace, restored=restored_trace,
                  status="LOCAL TRACE; M5.1 ACCEPTANCE OPEN")
    if args.action == "all":
        built, rejected = build_variants(record, source, args.m40, evidence,
                                         args.sdk_archive)
        overlap = capture(evidence / "overlap", qemu_sha, B_FIRST_PRIORITIES, ROLES)
        overlap_trace = trace(evidence / "overlap", qemu_sha, overlap["installed"],
                              B_FIRST_PRIORITIES,
                              expected_completed=baseline_order,
                              expect_simultaneous=True)
        variant = capture(evidence / "launch_order", qemu_sha, B_FIRST_PRIORITIES, ROLES)
        variant_trace = trace(evidence / "launch_order", qemu_sha, variant["installed"],
                              B_FIRST_PRIORITIES,
                              expected_completed=baseline_order,
                              expect_simultaneous=True)
        result["variant_images"] = built
        result["invalid_receiver_rejection"] = rejected
        result["overlap"] = overlap_trace
        result["launch_order"] = variant_trace
        result["reversed_completion_observed"] = False
        require(all(sha(evidence / name / file) == digest
                    for name, details in built.items()
                    for file, digest in (("system.xml", details["xml_sha256"]),
                                         ("loader.img", details["loader_sha256"]),
                                         ("capdl.json", details["capdl_sha256"]))),
                "disposable image changed during observation")
    require(validate_record(source)[1] == source_digest,
            "source record changed during observation")
    require(sha(__file__) == runner_digest, "overlap runner changed during observation")
    (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Evidence", evidence.relative_to(ROOT))
    print("M5.1 clean sequence", [(event["kind"], event["role"])
                                 for event in clean_trace["events"]])
    if args.action == "all":
        print("M5.1 overlap sequence", [(event["kind"], event["role"])
                                       for event in result["overlap"]["events"]])
        print("M5.1 launch-order sequence", [(event["kind"], event["role"])
                                           for event in result["launch_order"]["events"]])
    print("PASS M5.1 issue/receipt/return observation; acceptance OPEN")


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        sys.exit(f"FAIL M5.1 overlap: {exc}")
