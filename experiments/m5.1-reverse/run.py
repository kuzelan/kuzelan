"""Build a disposable B-first read image, then inspect its reply order."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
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
M51 = ROOT / "experiments/m5.1-read"
M50 = ROOT / "experiments/m5.0-layout"
M2 = ROOT / "experiments/m2-microkit-boot"
PRIORITIES = {"A": 1, "B": 2, "service": 3}
ROLES = {"A": "A.elf", "B": "B.elf", "service": "service.elf",
         "monitor": "monitor.elf"}
PCS = {0x20005c, 0x20003c, 0x2000d4, 0x200060, 0x200044, 0x2000d8,
       0x200100}
REQUEST_TAG = (0x4b5 << 12) | 1
RESPONSE_TAG = (0x4b6 << 12) | 2


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def build(record_dir, m40_dir, overlap_source, output_dir, sdk_archive=None):
    source_hashes = {"client": digest(HERE / "client.rs"),
                     "service": digest(HERE / "service.rs")}
    overlap = runpy.run_path(str(overlap_source))
    record, record_digest, _ = overlap["validate_record"](record_dir)
    m51 = runpy.run_path(str(M51 / "run.py"))
    m40 = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    m50 = runpy.run_path(str(M50 / "run.py"))
    m2 = runpy.run_path(str(M2 / "run.py"))
    m40_info = m51["check_m40"](m40_dir, m40)
    if m40_info["manifest"] != record["m40"]["manifest"]:
        raise ValueError("M4.0 and M5.1 source records differ")
    archive = Path(sdk_archive).resolve() if sdk_archive else m2["ARCHIVE"]
    if digest(archive) != record["sdk_archive"]:
        raise ValueError("SDK archive differs")
    output_dir.mkdir(parents=True)
    with tempfile.TemporaryDirectory(dir=output_dir) as tmp:
        work = Path(tmp)
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(work),
                        "microkit-sdk-2.4.0/bin/microkit",
                        "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
                        "microkit-sdk-2.4.0/VERSION"], check=True, timeout=60)
        sdk = work / "microkit-sdk-2.4.0"
        board = sdk / "board/qemu_virt_aarch64/release"
        if digest(sdk / "bin/microkit") != record["builder"]:
            raise ValueError("builder differs")
        for name, target in (("kernel.elf", "elf/sel4.elf"),
                             ("gen_config.h", "include/kernel/gen_config.h"),
                             ("gen_config.json", "include/kernel/gen_config.json"),
                             ("invocations_all.json", "invocations_all.json"),
                             ("platform_gen.json", "platform_gen.json")):
            shutil.copyfile(m40_dir / "restricted" / name, board / target)
            if digest(board / target) != m40["DISABLED"][name]:
                raise ValueError(f"wrong restricted {name}")
        if (digest(board / "elf/initialiser.elf") != record["initialiser"]
                or digest(board / "elf/monitor.elf") != record["monitor"]):
            raise ValueError("setup ELF differs")
        common = ("--edition", "2024", "--target", m2["TARGET"], "-D", "warnings",
                  "-C", "panic=abort", "-C", "opt-level=s",
                  "-C", f"link-arg=-T{board / 'lib/microkit.ld'}",
                  "-L", f"native={board / 'lib'}", "-l", "static=microkit")
        m2["run"]("rustc", *common, "--cfg", "role_a", HERE / "client.rs",
                  "-o", work / "A.elf", cwd=work)
        m2["run"]("rustc", *common, HERE / "service.rs",
                  "-o", work / "service.elf", cwd=work)
        shutil.copyfile(record_dir / "clean/B.elf", work / "B.elf")
        xml = (record_dir / "clean/system.xml").read_text()
        changed = (xml.replace('name="A" priority="2"', 'name="A" priority="1"')
                   .replace('name="B" priority="1"', 'name="B" priority="2"'))
        if changed == xml or changed.count('priority="3"') != 1:
            raise ValueError("priority control not applied")
        image, spec = m51["build_image"](m2, sdk, work, "reverse", changed)
        generated = overlap["inspect"](spec, PRIORITIES)
        payload = m50["kernel_payload"]((board / "elf/sel4.elf").read_bytes(),
                                        (image / "loader.img").read_bytes())
        if payload["sha256"] != record["kernel_payload"]["sha256"]:
            raise ValueError("kernel bytes differ")
        m51["save_image"](image, output_dir / "image", board)
        restored_image, restored_spec = m51["build_image"](m2, sdk, work,
                                                           "restored", changed)
        if (overlap["inspect"](restored_spec, PRIORITIES) != generated
                or (restored_image / "loader.img").read_bytes()
                != (image / "loader.img").read_bytes()):
            raise ValueError("disposable image failed exact restoration")
        m51["save_image"](restored_image, output_dir / "restored", board)
        disassemblies = {}
        for role in ("A", "service"):
            output = subprocess.run(["xcrun", "llvm-objdump", "-d",
                                     "--no-show-raw-insn",
                                     str(output_dir / "image" / f"{role}.elf")], check=True,
                                    capture_output=True, text=True, timeout=30).stdout
            (output_dir / f"{role}.disasm").write_text(output)
            disassemblies[role] = output
        found = re.search(r"(?m)^([0-9a-f]+) <protected>:$", disassemblies["service"])
        if not found:
            raise ValueError("service callback symbol missing")
        service_pc = int(found.group(1), 16)
        if (service_pc != 0x200068
                or not all(f"  {pc:x}:" in disassemblies["A"]
                           and "svc\t#0" in disassemblies["A"].split(f"  {pc:x}:", 1)[1].splitlines()[0]
                           for pc in (0x20005c, 0x2000d4))):
            raise ValueError("compiled call or service callback PCs changed")
        info = dict(record_sha256=record_digest,
                    overlap_source_sha256=digest(overlap_source),
                    m40_manifest_sha256=digest(m40_dir / "manifest.json"),
                    m40_probe_sha256=digest(m40_dir / "probe.json"),
                    source_sha256=source_hashes,
                    runner_sha256=digest(__file__),
                    role_sha256={r: digest(output_dir / "image" / r)
                                 for r in ("A.elf", "B.elf", "service.elf")},
                    loader_sha256=digest(output_dir / "image/loader.img"),
                    restored_loader_sha256=digest(output_dir / "restored/loader.img"),
                    capdl_sha256=digest(output_dir / "image/capdl.json"),
                    kernel_payload_sha256=payload["sha256"],
                    service_callback_pc=service_pc,
                    generated=generated)
        if ({"client": digest(HERE / "client.rs"),
             "service": digest(HERE / "service.rs")} != source_hashes):
            raise ValueError("variant sources changed during build")
        (output_dir / "build.json").write_text(json.dumps(info, indent=2) + "\n")
        return info


def trace(image, overlap, qemu_sha, baseline, service_pc):
    """Check the compiled A variant and unchanged B/service breakpoints."""
    Remote = overlap["Remote"]
    core_registers = overlap["core_registers"]
    current = overlap["current"]
    require = overlap["require"]
    pcs = set(PCS) | {service_pc}
    command = overlap["qemu_command"](qemu_sha) + ["-icount", "shift=0,align=off,sleep=off"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=image, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 120
            remote.stop("?")
            remote.ok("Z1,220d88,4")
            remote.stop("c")
            remote.ok("z1,220d88,4")
            snapshot = overlap["installed"](remote, priorities=PRIORITIES)
            require(snapshot == baseline, "installed authority changed before calls")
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
                        f"unexpected breakpoint {pc:#x} pstate {regs[33]}")
                remote.ok(f"z1,{pc:x},4")
                role = next((name for name, child in snapshot["children"].items()
                             if child["tcb"] == tcb), None)
                require(role is not None, "unknown task at breakpoint")
                single_use = False
                if (role, pc) in (("A", 0x20005c), ("A", 0x2000d4)):
                    require(remote.read(pc, 4) == b"\x01\x00\x00\xd4", "A issue not SVC")
                    word = 0 if pc == 0x20005c else 512
                    require(regs[:8] == (75, REQUEST_TAG, word, 0, 0, 0, 0,
                                         (1 << 64) - 1), "A issue registers differ")
                    events.append(dict(kind="issue", role="A", pc=pc, word=word,
                                       regs=list(regs[:8])))
                    single_use = True
                elif role == "B" and pc == 0x20003c:
                    require(remote.read(0x200040, 4) == b"\x01\x00\x00\xd4",
                            "B issue not SVC")
                    remote.stop("s")
                    regs = core_registers(remote)
                    require(regs[32] == 0x200040 and current(remote) == tcb,
                            "B issue not reached")
                    require(regs[:8] == (75, REQUEST_TAG, 1, 0, 0, 0, 0,
                                         (1 << 64) - 1), "B issue registers differ")
                    events.append(dict(kind="issue", role="B", pc=0x200040,
                                       word=1, regs=list(regs[:8])))
                    single_use = True
                elif role == "service" and pc == service_pc:
                    event = overlap["receipt_event"](remote, snapshot, regs, tcb)
                    event["pc"] = service_pc
                    events.append(event)
                elif (role, pc) in (("A", 0x200060), ("A", 0x2000d8),
                                    ("B", 0x200044)):
                    events.append(dict(kind="return", role=role, pc=pc,
                                       reply=list(regs[1:4])))
                elif role == "A" and pc == 0x200100:
                    seen_done = True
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
                raise ValueError(f"incomplete reverse trace {events!r}")
            ordering = overlap["check_events"](
                events, expected_completed=[("B", 1), ("A", 0), ("A", 512)],
                expect_simultaneous=True)
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                frames = {role: snapshot["children"][role]["space"][0x201000]["pa"]
                          for role in ("A", "B", "service")}
                require(len(set(frames.values())) == 3
                        and snapshot["store_frame"] not in frames.values(),
                        "trace or store frame alias")
                a = struct.unpack("<16Q", remote.read(frames["A"] + 8, 128))
                b = struct.unpack("<16Q", remote.read(frames["B"] + 8, 128))
                count = overlap["Walker"](remote.read).words(frames["service"] + 0x488)[0]
                rows = struct.unpack("<24Q", remote.read(frames["service"] + 8, 192))
                store_hash = sha256(remote.read(snapshot["store_frame"], 48)).hexdigest()
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            require(count == 3 and store_hash == overlap["STORE_HASH"],
                    "service count or store changed")
            require(a[:5] == (2, 0, RESPONSE_TAG, 2, 11)
                    and a[8:13] == (2, 512, RESPONSE_TAG, 1, 0)
                    and b[:5] == (2, 1, RESPONSE_TAG, 2, 22),
                    "client buffers differ")
            actual = [tuple(rows[i:i + 8]) for i in (0, 8, 16)]
            require(actual == [(4, REQUEST_TAG, 1, 1, 1, 1, 2, 22),
                               (3, REQUEST_TAG, 0, 0, 0, 1, 2, 11),
                               (3, REQUEST_TAG, 512, 0, 512, 1, 1, 0)],
                    "service policy trace order or result differs")
            return dict(events=events, ordering=ordering, installed=snapshot,
                        command=command, client_A=list(a), client_B=list(b),
                        service_trace=actual, store_prefix_sha256=store_hash)
        finally:
            vm.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "observe", "all"))
    parser.add_argument("--record", required=True)
    parser.add_argument("--m40", required=True)
    parser.add_argument("--overlap-source", default=ROOT / "experiments/m5.1-overlap/run.py")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--sdk-archive")
    args = parser.parse_args()
    record_dir = Path(args.record).resolve()
    output_dir = Path(args.output_dir).resolve()
    source = Path(args.overlap_source).resolve()
    if args.action in ("build", "all"):
        result = build(record_dir, Path(args.m40).resolve(), source, output_dir,
                       args.sdk_archive)
        print("B-first control image", result["loader_sha256"])
    if args.action in ("observe", "all"):
        overlap = runpy.run_path(str(source))
        record, record_hash, _ = overlap["validate_record"](record_dir)
        build_info = json.loads((output_dir / "build.json").read_text())
        m40_dir = Path(args.m40).resolve()
        if (build_info["record_sha256"] != record_hash
                or build_info["overlap_source_sha256"] != digest(source)
                or build_info["m40_manifest_sha256"] != digest(m40_dir / "manifest.json")
                or build_info["m40_probe_sha256"] != digest(m40_dir / "probe.json")):
            raise ValueError("build inputs changed")
        for case in ("image", "restored"):
            for role, hash_ in build_info["role_sha256"].items():
                if digest(output_dir / case / role) != hash_:
                    raise ValueError(f"{case} {role} changed after build")
            if digest(output_dir / case / "loader.img") != build_info["loader_sha256"]:
                raise ValueError(f"{case} loader changed after build")
        qemu_sha = record["m40"]["qemu"]
        results = {}
        for case in ("image", "restored"):
            baseline = overlap["capture"](output_dir / case, qemu_sha,
                                          PRIORITIES, ROLES)
            results[case] = trace(output_dir / case, overlap, qemu_sha,
                                  baseline["installed"],
                                  build_info["service_callback_pc"])
        if (results["image"]["installed"] != results["restored"]["installed"]
                or results["image"]["events"] != results["restored"]["events"]
                or results["image"]["client_A"] != results["restored"]["client_A"]
                or results["image"]["client_B"] != results["restored"]["client_B"]
                or results["image"]["service_trace"] != results["restored"]["service_trace"]):
            raise ValueError("restored trace differs")
        if digest(__file__) != build_info["runner_sha256"]:
            raise ValueError("runner changed since build")
        if ({"client": digest(HERE / "client.rs"),
             "service": digest(HERE / "service.rs")}
                != build_info["source_sha256"]):
            raise ValueError("variant source changed since build")
        if overlap["validate_record"](record_dir)[1] != record_hash:
            raise ValueError("M5.1 record changed during observation")
        if digest(source) != build_info["overlap_source_sha256"]:
            raise ValueError("overlap observer changed during observation")
        (output_dir / "observe.json").write_text(json.dumps(results, indent=2) + "\n")
        print("Observed", [(e["kind"], e["role"]) for e in results["image"]["events"]])
        print("PASS M5.1 local overlap and reversed completion; acceptance OPEN")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M5.1 reverse: {exc}")
