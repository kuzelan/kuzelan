"""Trace the pinned disabled-client SIMD fault through monitor non-reply."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SEND_IPC = 0xFFC001B680
AFTER_TRANSFER = 0xFFC001B6E8
AFTER_REPLY_LINK = 0xFFC001B754
MONITOR_RETURN = 0x200478
MONITOR_UNHANDLED = 0x200A04
MONITOR_RECEIVE_AGAIN = 0x200474
MONITOR_TAG = 0x8001  # VCPUFault label 8, one message word.


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(source_root):
    fp = runpy.run_path(str(source_root / "experiments/m5.3-fp/run.py"))
    mint_fp = fp["load"](source_root)
    return fp, mint_fp


def source_set(source_root, fp, mint_fp):
    result = fp["sources"](source_root, mint_fp)
    result["experiments/m5.3-fp-completion/run.py"] = sha(HERE / "run.py")
    return result


def boot(record_dir, record, observed, m51, mint_fp):
    return mint_fp._boot(record_dir / "clean", record["m40"]["qemu"],
                         observed["clean"]["installed"], m51["PRIORITIES"])


def control(record_dir, record, observed, m51, fp, mint_fp):
    """The same compiled breakpoint must work on ordinary, unfaulted IPC."""
    m53 = mint_fp.m53
    command, client, vm, remote, snapshot = boot(
        record_dir, record, observed, m51, mint_fp)
    watchdog = threading.Timer(15, vm.kill)
    try:
        watchdog.start()
        remote.deadline = time.monotonic() + 10
        regs = m53.kernel_stop(remote, SEND_IPC)
        require(m53.current(remote) == snapshot["children"]["A"]["tcb"],
                "normal sendIPC control did not belong to A")
        require(remote.read(SEND_IPC, 4) == bytes.fromhex("fd7bbba9"),
                "normal sendIPC entry changed")
        return (dict(pc=regs[32], caller_tcb=snapshot["children"]["A"]["tcb"],
                     command=command), snapshot)
    finally:
        watchdog.cancel()
        vm.kill()
        vm.wait(timeout=5)
        client.close()


def trial(record_dir, record, observed, m51, fp, mint_fp, role, target):
    """One target per fresh boot, avoiding GDB continuation after a fault stop."""
    m53 = mint_fp.m53
    command, client, vm, remote, snapshot = boot(
        record_dir, record, observed, m51, mint_fp)
    watchdog = threading.Timer(20, vm.kill)
    try:
        watchdog.start()
        done, child, service_frame, count, store = mint_fp._completion(
            remote, snapshot, role)
        require(remote.read(done, 4) == bytes.fromhex("c0035fd6"),
                "expected return instruction missing before injection")
        remote.ok(f"M{done:x},4:{fp['SIMD_OPCODE'].hex()}")
        require(remote.read(done, 4) == fp["SIMD_OPCODE"],
                "SIMD injection missing")
        trap = m53.kernel_stop(remote, mint_fp.prior.VCPU_FAULT)
        require(trap[0] == fp["VCPU_ESR"] and m53.current(remote) == child["tcb"],
                "wrong VCPU fault")
        fault = m53.kernel_stop(remote, mint_fp.prior.HANDLE_FAULT)
        require(fault[0] == (1 << 39) + child["tcb"],
                "wrong fault source")
        remote.deadline = time.monotonic() + 12
        remote.ok(f"Z1,{target:x},4")
        remote.stop("c")
        remote.ok(f"z1,{target:x},4")
        regs = m53.core_registers(remote)
        require(regs[32] == target
                and regs[33] & 31 in ((8, 9) if target > 0x100000000 else (0,)),
                f"wrong stop {regs[32]:#x}, PSTATE {regs[33]:#x} for {target:#x}")
        monitor = snapshot["children"]["monitor"]
        active = child if target > 0x100000000 else monitor
        require(m53.current(remote) == active["tcb"],
                "wrong active TCB at target")
        child_state = fp["read_tcb"](remote, child["tcb"])
        monitor_state = fp["read_tcb"](remote, monitor["tcb"])
        peer = snapshot["children"]["B" if role == "A" else "A"]
        require(child_state["flags"] & 1
                and fp["read_tcb"](remote, peer["tcb"])["flags"] & 1
                and child_state["saved_pc"] == done,
                "disabled flag, peer flag or fault PC changed")
        if target == AFTER_TRANSFER:
            require(regs[20] == (1 << 39) + monitor["tcb"]
                    and child_state["state"] == 1
                    and monitor_state["state"] == 3,
                    "fault did not transfer to blocked monitor receiver")
        else:
            require(child_state["state"] == 5 and monitor_state["state"] == 1,
                    "faulting client not blocked on reply with monitor running")
        if target == MONITOR_RETURN:
            require(regs[0] == (1 if role == "A" else 2)
                    and regs[1] == MONITOR_TAG and regs[2] == fp["VCPU_ESR"],
                    "monitor did not receive role badge and VCPU fault")
        if target == MONITOR_UNHANDLED:
            require(regs[20] == fp["VCPU_ESR"]
                    and regs[0] == 0x1C000000 and regs[1] == 0xF0005500,
                    "monitor handled-fault comparison differs")
            require(remote.read(0x200A0C, 4) == bytes.fromhex("97feff17"),
                    "monitor return-to-receive branch changed")
        if target == MONITOR_RECEIVE_AGAIN:
            require(regs[0] == 1 and regs[6] == 2 and regs[7] == (1 << 64) - 7,
                    "monitor did not loop to its receive syscall")
        require(mint_fp.prior.trace_bytes(remote, service_frame) == count
                and mint_fp.prior.store_bytes(remote, snapshot["store_frame"]) == store,
                "fault changed service state")
        return dict(role=role, target=target, command=command, done_pc=done,
                    active_tcb=active["tcb"], child_state=child_state,
                    monitor_state=monitor_state, x0=regs[0], x1=regs[1],
                    x2=regs[2], x20=regs[20], service_count=count)
    finally:
        watchdog.cancel()
        vm.kill()
        vm.wait(timeout=5)
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "all"))
    parser.add_argument("--record", required=True, type=Path)
    parser.add_argument("--m40", required=True, type=Path)
    parser.add_argument("--source-root", type=Path, default=ROOT)
    args = parser.parse_args()
    source_root = args.source_root.resolve()
    record_dir = args.record.resolve()
    m40_dir = args.m40.resolve()
    fp, mint_fp = load(source_root)
    fp["check_source"](source_root, m40_dir)
    record, observed, m51 = mint_fp.m53.check_record(record_dir)
    require(sha(m40_dir / "manifest.json") == record["m40"]["manifest"],
            "M4.0 manifest differs")
    require(sha(record_dir / "clean/loader.img")
            == sha(record_dir / "restored/loader.img"),
            "clean and restored loaders differ")
    before = source_set(source_root, fp, mint_fp)
    input_sha = (sha(record_dir / "record.json"), sha(m40_dir / "manifest.json"))
    if args.action == "check":
        print("PASS source and image pins; live fault route not run")
        return
    normal, baseline = control(record_dir, record, observed, m51, fp, mint_fp)
    targets = (AFTER_TRANSFER, AFTER_REPLY_LINK, MONITOR_RETURN,
               MONITOR_UNHANDLED, MONITOR_RECEIVE_AGAIN)
    traces = []
    for role in ("A", "B"):
        for target in targets:
            traces.append(trial(record_dir, record, observed, m51,
                                fp, mint_fp, role, target))
            require(source_set(source_root, fp, mint_fp) == before
                    and fp["check_source"](source_root, m40_dir)
                    == fp["EXPECTED_PREPROCESSED_SHA"]
                    and (sha(record_dir / "record.json"),
                         sha(m40_dir / "manifest.json")) == input_sha,
                    "source or input changed during trial")
            mint_fp.m53.check_record(record_dir)
    reader = runpy.run_path(str(source_root / "experiments/m5.1-read/read_observe.py"))
    restored = reader["history"](record_dir / "restored", record["m40"]["qemu"],
                                 baseline, m51["PRIORITIES"])
    require(json.loads(json.dumps(restored)) == observed["history"],
            "clean A0/B0/A2 restoration differs")
    require(source_set(source_root, fp, mint_fp) == before
            and (sha(record_dir / "record.json"),
                 sha(m40_dir / "manifest.json")) == input_sha,
            "source or input changed after restoration")
    payload = dict(base_revision="b3a5e2592b156680e7d695953a7a8f7e74dbcecd",
                   source_sha256=before, kernel_source_sha256=fp["EXPECTED_PREPROCESSED_SHA"],
                   m51_record_sha256=input_sha[0], m40_manifest_sha256=input_sha[1],
                   monitor_sha256=sha(record_dir / "clean/monitor.elf"),
                   normal_sendipc_control=normal, traces=traces,
                   restoration_sha256=sha256(json.dumps(restored, sort_keys=True).encode()).hexdigest(),
                   status="COMPLETED A/B VCPU FAULT DELIVERY AND MONITOR NON-REPLY ROUTE; M5.3 OPEN")
    evidence = ROOT / ".evidence/m53-fp-completion"
    evidence.mkdir(parents=True, exist_ok=True)
    output = evidence / f"result-{int(time.time())}.json"
    output.write_text(json.dumps(payload, indent=2) + "\n")
    print("PASS A/B fault delivery, monitor non-reply route, control and restoration; M5.3 OPEN")
    print("Evidence", output, sha(output))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as exc:
        sys.exit(f"FAIL M5.3 FP completion: {exc}")
