"""Check v3 (single), grant detection (grant), live enforcement (enforce), or all with debug regression.
The v2 comparison has separate release, prove and compare commands."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "experiments/m3-permissions"
HOST_RUNNER = ROOT / "experiments/m1-verified-read/run.py"
BOOT_RUNNER = ROOT / "experiments/m2-microkit-boot/run.py"
sys.path.insert(0, str(BASE))
from observer import capture, entry_bytes
from probe import compare, require
from embedded import IMAGE_SHA256 as IMAGE, decode
from policy import check_regression, reconcile
import guest_abi

BASELINE_TESTS = ("test_observer", "test_probe", "test_installed", "test_embedded", "test_policy",
                  "test_release_walk", "test_landing_machine", "test_single_observer", "test_single", "test_grant",
                  "test_enforcement", "test_cpu_profile")
COMPARISON_TESTS = ("test_release", "test_setup_machine", "test_initialiser_proof", "test_schedule_observer")
BASELINE_FILES = {"cpu_profile.py", "platform-v3.json", "test_cpu_profile.py", "stock_control.py",
                  "enforcement.py", "debug_trial.py", "trial_observer.py", "trial_image.py",
                  "trial_policy.py", "test_enforcement.py", "grant.py", "test_grant.py", "contract-v3.json", "single.rs", "landing.rs", "landing_machine.py",
                  "single_build.py", "single_observer.py", "single_policy.py", "single_proof.py",
                  "test_landing_machine.py", "test_single.py", "test_single_observer.py"}
COMPARISON_FILES = {"contract-v2.json", "release_build.py", "release_capture.py", "release_policy.py",
                    "initialiser_proof.py", "schedule_observer.py", "initialiser.rs", "scheduling.rs",
                    *(test + ".py" for test in COMPARISON_TESTS)}

KERNEL = "d5ae059a020d878641904a42e7764954710856945554ecf85ab342c7ba449750"
POLICY = "93d486e952c755008b9abffca1619e27f1e979eb5b128b865dba3127e5bf1de5"


def prepare(m2, work, config, kernel):
    host = platform.system(), platform.machine()
    require(host in m2["HOSTS"], "unsupported host")
    _, version, checksum = m2["HOSTS"][host]
    sha, run = m2["sha"], m2["run"]
    command = m2["QEMU"].copy()
    qemu = run(command[0], "--version").splitlines()[0]
    require(qemu.split()[:4] == ["QEMU", "emulator", "version", version], "unexpected QEMU")
    command[command.index("stdio")] = "null"
    command.extend(["-S", "-chardev", "stdio,id=dbg,signal=off", "-gdb", "chardev:dbg"])

    archive = m2["ARCHIVE"]
    require(archive.is_file() and sha(archive) == checksum, "run ./kuzelan m3 setup")
    sdk = work / m2["SDK"]
    board = sdk / "board" / m2["BOARD"] / config
    run("tar", "-xzf", archive, "-C", work, f"{sdk.name}/bin/microkit",
        board.relative_to(work), f"{sdk.name}/VERSION")
    require(sha(board / "elf/sel4.elf") == kernel, "unsupported kernel layout")
    rustc = run("rustc", "--version")
    require(rustc.startswith(f"rustc {m2['RUST']} "), "unexpected Rust")
    tools = dict(host=host, python=platform.python_version(), rustc=rustc, qemu=qemu,
                 qemu_sha256=sha(Path(shutil.which(command[0]))), command=command,
                 sdk_sha256=checksum, kernel_sha256=kernel)
    return sdk, board, tools


def run_probe(m2, work, full=False):
    sdk, board, tools = prepare(m2, work, "debug", KERNEL)
    sha = m2["sha"]
    m2["build"](sdk, work, "positive")
    image = work / "loader.img"
    require(sha(image) == IMAGE, "unexpected M2 image")
    task = entry_bytes(work / "task.elf")
    monitor = entry_bytes(board / "elf/monitor.elf")
    snapshot = capture(tools["command"], work, m2["ENV"], monitor, task, full=full)
    observed = snapshot[0] if full else snapshot
    require(sha(image) == IMAGE, "image changed during inspection")
    result = dict(**tools, loader_sha256=IMAGE,
                task_sha256=sha(work / "task.elf"), entry_sha256=hashlib.sha256(task).hexdigest(),
                observed=observed, graph="UNKNOWN")
    if full:
        header = board / "include/kernel/gen_config.h"
        result.update(embedded=decode(image.read_bytes()), live=snapshot[1],
                      config_sha256=sha(header), config=header.read_text())
    return result


def comparison(m2, before, *, prove=False):
    import initialiser_proof
    import release_build
    import release_capture
    import release_policy as release

    policy = release.contract((BASE / "contract-v2.json").read_bytes())
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        _, board, tools = prepare(m2, work, "release", guest_abi.KERNEL)
        guest_abi.profile((board / "include/kernel/gen_config.h").read_bytes())
        release_build.build(m2, work)
        image = work / "loader.img"
        payload = image.read_bytes()
        spec = release.decode_image(payload)
        release.check_calls(policy, spec["calls"])
        live = release_capture.capture(tools["command"], work, m2["ENV"])
        require(m2["sha"](image) == release.IMAGE, "release image changed during inspection")
        builds = {f: m2["sha"](work / f) for f in ("task.elf", "setup.elf", "stock.img")}
    verdict = release.verify(policy, spec, live)
    from test_release import challenge as challenge_release
    challenge_release(policy, spec, live)
    proof = None
    if prove:
        proof = initialiser_proof.prove(runpy.run_path(str(HOST_RUNNER)), payload, live["boot"], live["scheduler"])
    require(source_hashes(comparison=True) == before, "sources changed during release inspection")
    parent = ROOT / ".evidence/m3"
    parent.mkdir(exist_ok=True, parents=True)
    record = Path(tempfile.mkdtemp(dir=parent)) / "release.json"
    result = dict(**tools, sources=before, builds=builds, config_sha256=guest_abi.HEADER,
                  loader_sha256=release.IMAGE, contract_sha256=release.CONTRACT,
                  embedded=spec, live=live, comparison=verdict, initialiser_proof=proof)
    record.write_text(json.dumps(result, indent=2) + "\n")
    print("Evidence:", record.relative_to(ROOT))
    print("Comparison only (v2), release loader SHA-256:", release.IMAGE)
    print("M3.2a–e release inspection (v2)")
    for key, value in verdict.items():
        print(f"  {key}: {value}")
    print("PASS historical v2 release snapshot and controls.")
    if proof:
        print("M3.2f–i conditional proof for the v2 initialiser only")
        print("A64", proof["machine"])
        print("Verus", proof["verus"], proof["solver"], sorted(proof["functions"]))
        print("Rejected", proof["rejected"])
        scheduler = proof["scheduling"]
        print("M3.2j–m scheduling proof, combined checks", sorted(scheduler["functions"]))
        print("Rejected", scheduler["rejected"])
        print("PASS eligibility derived under the pinned MCS model and monotone timer.")
        print("Kernel correspondence and A64 semantics remain trusted. V2 is comparison only.")


def sdk_guest(m2, work):
    import cpu_profile
    import single_build

    _, board, tools = prepare(m2, work, "release", guest_abi.KERNEL)
    guest_abi.profile((board / "include/kernel/gen_config.h").read_bytes())
    single_build.build(m2, work)
    image = work / "loader.img"
    image.write_bytes(cpu_profile.restrict(image.read_bytes()))
    return dict(**tools, config_sha256=guest_abi.HEADER, kernel_payload_sha256=cpu_profile.KERNEL)


def measure_single(m2, before, *, extra=False, guest=sdk_guest):
    import cpu_profile
    import single_observer
    import single_policy
    import single_proof

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        tools = guest(m2, work)
        image = work / "loader.img"
        payload = image.read_bytes()
        if extra:
            import grant
            payload, spec = grant.specimen(payload)
            image.write_bytes(payload)
            digest = grant.EXTRA_IMAGE
        else:
            spec = single_policy.decode_image(payload)
            single_policy.check_calls(single_policy.contract(), spec["calls"])
            digest = single_policy.IMAGE
        require(m2["sha"](image) == digest, "unexpected guest before inspection")
        live = single_observer.capture(tools["command"], work, m2["ENV"], spec)
        require(m2["sha"](image) == digest, "single image changed during inspection")
        builds = {f: m2["sha"](work / f) for f in ("task.elf", "setup.elf", "landing.o", "stock.img")}
    if extra:
        verdict = grant.rejection(live, spec)
        proof = None
    else:
        from test_single_observer import challenge as challenge_single
        verdict = single_observer.verify(live, spec)
        challenge_single(live, spec)
        proof = single_proof.prove(runpy.run_path(str(HOST_RUNNER)), payload, live["boot"])
    require(source_hashes() == before, "sources changed during handover")
    return dict(**tools, sources=before, builds=builds,
                loader_sha256=digest, contract_sha256=single_policy.CONTRACT,
                platform_sha256=cpu_profile.CONTRACT,
                embedded=spec, live=live, comparison=verdict, proof=proof)


def handover(m2, before, *, exercise_grant):
    clean = measure_single(m2, before)
    records = {"single": clean}
    if exercise_grant:
        import grant
        from test_grant import challenge
        extra = measure_single(m2, before, extra=True)
        restored = measure_single(m2, before)
        grant.compare(clean, extra, restored)
        controls = challenge(clean, extra, restored)
        records.update(extra=extra, restored=restored)
        require(source_hashes() == before, "sources changed during M3.3")
    parent = ROOT / ".evidence/m3"
    parent.mkdir(exist_ok=True, parents=True)
    directory = Path(tempfile.mkdtemp(dir=parent))
    for name, run in records.items():
        record = directory / (name + ".json")
        record.write_text(json.dumps(run, indent=2) + "\n")
        print("Evidence:", record.relative_to(ROOT))
        match = run["comparison"]
        print(name, run["loader_sha256"], match["verdict"], match["holder"], "slot", match["slot"],
              match["object"], "expected", match["expected"], "installed", match["installed"],
              "extra", match["added"])
    if exercise_grant:
        summary = dict(offset=grant.OFFSET, rejected=controls, runs=[
            dict(name=k, record_sha256=m2["sha"](directory / (k + ".json")),
                 loader_sha256=r["loader_sha256"], comparison=r["comparison"])
            for k, r in records.items()])
        record = directory / "grant.json"
        record.write_text(json.dumps(summary, indent=2) + "\n")
        print("Evidence:", record.relative_to(ROOT))
        print("PASS M3.3: rejected installed send in task slot 1. Clean v3 image and proof restored.")
    proof = clean["proof"]
    print("M3 baseline (v3, single user TCB), loader SHA-256:", clean["loader_sha256"])
    print("A64", proof["machine"], proof["landing"])
    print("Verus", proof["verus"], proof["solver"], sorted(proof["functions"]))
    print("Rejected", proof["rejected"])
    print("PASS clean v3 handover safety under arbitrary scheduling delays in the single-TCB model.")
    print("Kernel and A64 semantics remain trusted. No liveness claim.")
    return clean


def enforce(m2, before, baseline):
    import enforcement
    result = enforcement.run(m2, prepare, baseline, sdk_guest)
    require(source_hashes() == before, "sources changed during M3.5")
    parent = ROOT / ".evidence/m3"
    parent.mkdir(exist_ok=True, parents=True)
    record = Path(tempfile.mkdtemp(dir=parent)) / "enforcement.json"
    record.write_text(json.dumps(result, indent=2) + "\n")
    print("Evidence:", record.relative_to(ROOT))
    print("PASS M3.5–6: restricted effects matched, stock and debug excess confirmed.",
          len(result["rejected"]), "release controls rejected.")


def source_hashes(*, comparison=False):
    boot = ROOT / "experiments/m2-microkit-boot"
    inputs = [ROOT / "kuzelan", HOST_RUNNER, BOOT_RUNNER, boot / "task.rs", boot / "system.xml",
              boot / "serial_observer.py", BASE / "setup.ld",
              ROOT / "tools/verification/qemu_remote.py"]
    excluded = BASELINE_FILES if comparison else COMPARISON_FILES
    for path in sorted(BASE.iterdir()):
        if path.suffix not in (".rs", ".py", ".json"):
            continue
        if path.name in excluded:
            continue
        inputs.append(path)
    return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}


def run_tests(modules):
    subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", *modules],
                   cwd=BASE, check=True, timeout=30)


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m3", description=__doc__)
    parser.add_argument("action", choices=("setup", "check", "probe", "inspect", "single", "grant", "enforce", "all",
                                            "release", "prove", "compare"))
    action = parser.parse_args().action
    is_comparison = action in ("release", "prove", "compare")
    before = source_hashes(comparison=is_comparison)
    m2 = runpy.run_path(str(BOOT_RUNNER))
    if action == "setup":
        m2["execute"]("setup")
        return
    if action == "enforce":
        enforce(m2, before, measure_single(m2, before))
        return
    if action in ("single", "grant"):
        handover(m2, before, exercise_grant=action == "grant")
        return
    if is_comparison:
        if action == "compare":
            run_tests(COMPARISON_TESTS)
        comparison(m2, before, prove=action != "release")
        return
    policy = (BASE / "contract.json").read_bytes()
    require(hashlib.sha256(policy).hexdigest() == POLICY, "contract differs from reviewed baseline")
    contract = json.loads(policy)
    if action in ("check", "all"):
        run_tests(BASELINE_TESTS)
        if action == "check":
            require(source_hashes() == before, "sources changed during tests")
            return
    with tempfile.TemporaryDirectory() as tmp:
        full = action in ("inspect", "all")
        result = run_probe(m2, Path(tmp), full)
        if full:
            live, spec = result["live"], result["embedded"]
            header = result.pop("config")
            diff = reconcile(contract, spec, live, header)
            result.update(comparison=diff, graph=diff["verdict"])
    result["contract_sha256"] = POLICY
    require(source_hashes() == before, "sources changed during inspection")
    result["sources"] = before
    observed = result["observed"]
    if not full:
        compare(observed, contract)
    parent = ROOT / ".evidence/m3"
    parent.mkdir(exist_ok=True, parents=True)
    record = Path(tempfile.mkdtemp(dir=parent)) / ("inspection.json" if full else "sample.json")
    record.write_text(json.dumps(result, indent=2) + "\n")
    print("Evidence:", record.relative_to(ROOT))
    if full:
        print(f"M3.2 inspected {len(spec['objects'])} embedded objects and {len(live['threads'])} threads")
        for role, space in live["spaces"].items():
            print(f"{role}: {len(space['pages'])} mapped pages")
        for key in ("policy_to_embedded", "embedded_to_installed", "policy_to_installed"):
            print(key, "DIFFERENCES" if diff[key] else "MATCH (declared child objects)")
            for change in diff[key]:
                print(f"  {change['path']} expected {change['expected']}, found {change['actual']}")
        print("Shared frames with the initialiser:", len(diff["aliases"]), "| setup RWX pages:",
              len(diff["setup_writable_executable"]))
        for view, holders in diff["unlisted_operations"].items():
            for holder, operations in holders.items():
                print(f"Unlisted VSpace operations ({view} {holder}, source review):",
                      ", ".join(operations))
        print("Additional debug calls (build and source review):", ", ".join(diff["ambient"]))
        print("M3.2 contract:", diff["verdict"], flush=True)
        if action == "inspect":
            sys.exit(2 if diff["verdict"] == "REJECT" else 1)
        check_regression(diff, spec)
        from test_policy import challenge
        challenge(contract, spec, live, header)
        print("PASS regression: reproduced the expected rejection.")
        enforce(m2, before, handover(m2, before, exercise_grant=True))
        return
    print(f"Task slot 1 -> notification {observed['notification']:#x} receive only, badge 0")
    print(f"Entry {observed['entry']:#x} -> frame {observed['frame']:#x} read + execute")
    print("M3.2 sample MATCH | full authority graph UNKNOWN")


if __name__ == "__main__":
    try:
        main()
    except (ImportError, OSError, ValueError, subprocess.SubprocessError, struct.error, RuntimeError, KeyError, IndexError, TypeError) as exc:
        sys.exit(f"M3 check failed: {exc}. No acceptance.")
