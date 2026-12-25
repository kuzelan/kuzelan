"""Follow a disabled-client SIMD fault through pinned kernel fault delivery."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SIMD_OPCODE = bytes.fromhex("40e7024f")  # MOVI V0.16B,#0x5a.
VCPU_ESR = 0x1FE00000
SEND_FAULT_BRANCH = 0xFFC001BC90  # Optimized handleFault tail branch to sendIPC.
EXPECTED_PREPROCESSED_SHA = "a0017967a5faa4f2512ad60243187b18caac58282f054ca19444c2dbf9473c10"


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def sources(source_root, mint_fp):
    """Pin every imported experiment helper used by the live route."""
    paths = (source_root / "experiments/m5.3-mint-fp/mint_fp.py",
             source_root / "experiments/m5.3-direct/direct.py",
             source_root / "experiments/m5.3-enforcement/run.py",
             source_root / "experiments/m5.1-read/read_observe.py")
    result = {"experiments/m5.3-fp/run.py": sha(HERE / "run.py")}
    result.update({str(path.relative_to(source_root)): sha(path) for path in paths})
    result.update(mint_fp.m53.sources())
    return result


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_physical_word(remote, pa):
    remote.ok("Qqemu.PhyMemMode:1")
    try:
        return int.from_bytes(remote.read(pa, 8), "little")
    finally:
        remote.ok("Qqemu.PhyMemMode:0")


def read_tcb(remote, tcb):
    return dict(state=read_physical_word(remote, tcb + 0x340) & 0xF,
                flags=read_physical_word(remote, tcb + 0x358),
                saved_pc=read_physical_word(remote, tcb + 0x110))


def load(source_root):
    directory = source_root / "experiments/m5.3-mint-fp"
    require((directory / "mint_fp.py").is_file(), "integrated Mint/FP source missing")
    sys.path.insert(0, str(directory))
    import mint_fp  # noqa: E402
    require(mint_fp.ROOT == source_root, "Mint/FP module root differs")
    return mint_fp


def check_source(source_root, m40):
    kernel = m40 / "restricted/kernel_all_pp.c"
    require(sha(kernel) == EXPECTED_PREPROCESSED_SHA,
            "restricted kernel source differs")
    text = kernel.read_text()
    for piece in ("if (thread->tcbFlags & seL4_TCBFlag_fpuDisabled) {\n        disableFpu();",
                  "if (flags & seL4_TCBFlag_fpuDisabled) {",
                  "current_fault = seL4_Fault_VCPUFault_new(hsr); handleFault(ksCurThread);",
                  "bool_t hasFaultHandler = sendFaultIPC(tptr, faultHandlerCap,"):
        require(piece in text, f"missing pinned FPU or fault path: {piece[:35]}")
    require(sha(source_root / "experiments/m5.1-read/system.xml")
            == "e1197683a2c10e9749d0f86a1dd817f2cb00499cf208ecb0f769fe02111980ac",
            "M5.1 XML differs")
    return sha(kernel)


def follow(source_root, record_dir, m40_dir, mint_fp, role):
    m53 = mint_fp.m53
    prior = mint_fp.prior
    record, observed, m51 = m53.check_record(record_dir)
    require(sha(m40_dir / "manifest.json") == record["m40"]["manifest"],
            "M4.0 manifest does not match M5.1")
    require(record_dir.joinpath("clean/loader.img").read_bytes()
            == record_dir.joinpath("restored/loader.img").read_bytes(),
            "clean and restored loaders differ")
    command, client, vm, remote, snapshot = mint_fp._boot(
        record_dir / "clean", record["m40"]["qemu"],
        observed["clean"]["installed"], m51["PRIORITIES"])
    try:
        print(f"{role}: boot and installed check", flush=True)
        done, child, service_frame, count, store = mint_fp._completion(remote, snapshot, role)
        print(f"{role}: normal completion", flush=True)
        require(child["fpu_disabled"] is True and not any(
                cap["type"] == "tcb" for cap in child["leaf"].values()),
                f"{role}: client FPU or TCB authority differs")
        before = read_tcb(remote, child["tcb"])
        require(before["flags"] & 1 and before["state"] in (1, 2),
                f"{role}: FPU flag or runnable state differs before injection")
        remote.ok(f"M{done:x},4:{SIMD_OPCODE.hex()}")
        require(remote.read(done, 4) == SIMD_OPCODE, "SIMD opcode injection failed")
        trap = m53.kernel_stop(remote, prior.VCPU_FAULT)
        print(f"{role}: VCPU fault", flush=True)
        require(trap[0] == VCPU_ESR and m53.current(remote) == child["tcb"],
                f"{role}: SIMD did not trap as its own VCPU fault")
        fault = m53.kernel_stop(remote, prior.HANDLE_FAULT)
        print(f"{role}: handleFault", flush=True)
        require(fault[0] == (1 << 39) + child["tcb"]
                and m53.current(remote) == child["tcb"],
                f"{role}: wrong fault source")
        at_fault = read_tcb(remote, child["tcb"])
        require(at_fault["flags"] & 1 and at_fault["saved_pc"] == done,
                f"{role}: FPU flag or fault PC changed")
        remote.ok(f"Z1,{SEND_FAULT_BRANCH:x},4")
        remote.stop("c")
        print(f"{role}: fault send branch", flush=True)
        sent = m53.core_registers(remote)
        remote.ok(f"z1,{SEND_FAULT_BRANCH:x},4")
        require(sent[32] == SEND_FAULT_BRANCH and sent[6] == (1 << 39) + child["tcb"]
                and m53.current(remote) == child["tcb"],
                f"{role}: fault was not sent by its TCB")
        require(remote.read(SEND_FAULT_BRANCH, 4) == bytes.fromhex("7cfeff17"),
                f"{role}: fault dispatch branch changed")
        after = read_tcb(remote, child["tcb"])
        peer_role = "B" if role == "A" else "A"
        peer = read_tcb(remote, snapshot["children"][peer_role]["tcb"])
        require(m53.current(remote) == child["tcb"]
                and after["flags"] & 1 and peer["flags"] & 1
                and after["saved_pc"] == done,
                f"{role}: fault branch, saved PC or disabled FPU flags changed")
        require(prior.trace_bytes(remote, service_frame) == count
                and prior.store_bytes(remote, snapshot["store_frame"]) == store,
                f"{role}: fault changed service state")
        reader = runpy.run_path(str(source_root / "experiments/m5.1-read/read_observe.py"))
        restoration = reader["history"](record_dir / "restored", record["m40"]["qemu"],
                                         snapshot,
                                         m51["PRIORITIES"])
        require(json.loads(json.dumps(restoration)) == observed["history"],
                f"{role}: restored A0/B0/A2 history differs")
        return dict(role=role, command=command, done_pc=done,
                    before=before, fault=at_fault, after=after,
                    trap_pc=prior.VCPU_FAULT, esr=trap[0],
                    fault_handler_pc=prior.HANDLE_FAULT,
                    send_fault_branch_pc=sent[32],
                    peer_role=peer_role, peer_flags=peer["flags"],
                    service_count=count, store_sha256=store,
                    restoration_sha256=sha256(json.dumps(restoration, sort_keys=True).encode()).hexdigest())
    finally:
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
    source_sha = check_source(source_root, m40_dir)
    mint_fp = load(source_root)
    mint_fp.m53.check_record(record_dir)
    if args.action == "check":
        print("PASS M5.3 FP pinned source and M5.1 record; live route not run")
        return
    before = sources(source_root, mint_fp)
    record_before = sha(record_dir / "record.json")
    manifest_before = sha(m40_dir / "manifest.json")
    traces = []
    for role in ("A", "B"):
        traces.append(follow(source_root, record_dir, m40_dir, mint_fp, role))
        require(sources(source_root, mint_fp) == before
                and check_source(source_root, m40_dir) == source_sha
                and sha(record_dir / "record.json") == record_before
                and sha(m40_dir / "manifest.json") == manifest_before,
                "FP source or input changed during live trial")
        mint_fp.m53.check_record(record_dir)
    evidence = ROOT / ".evidence/m53-fp"
    evidence.mkdir(parents=True, exist_ok=True)
    output = evidence / f"result-{int(time.time())}.json"
    payload = dict(source_sha256={**before, "kernel_all_pp.c": source_sha},
                   m51_record=sha(record_dir / "record.json"),
                   m40_manifest=sha(m40_dir / "manifest.json"), traces=traces,
                   status="LOCAL DISABLED-CLIENT FP FAULT BRANCH; M5.3 ACCEPTANCE OPEN")
    output.write_text(json.dumps(payload, indent=2) + "\n")
    print("PASS M5.3 A/B disabled-FP fault branch and restoration; acceptance OPEN")
    print("Evidence", output, sha(output))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as exc:
        sys.exit(f"FAIL M5.3 FP: {exc}")
