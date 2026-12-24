"""Reproduce the M4.0 QEMU kernel build and controls. Only setup downloads."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

SRC = Path(__file__).resolve().parent
ROOT = SRC.parents[1]
CLASSIC = ROOT / "experiments/m2.6-classic-boot"
CACHE = ROOT / ".tools/m26"
OLD_REVISION = "6afa59fbcddffdb7029ab5559c10a0cad5caaa74"
OLD_ARCHIVE = "e7ec8691a51ed153e44c7bc06c0e57f3f1ceab6529a7c0a41137ba210caea7db"
REVISION = "8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d"
ARCHIVE = "8eba986708cce85cf174bf7488a9d6616ff2dc4b46b070b5e371572444f3b741"
UPSTREAM = ROOT / ".tools/m40" / f"seL4-{REVISION}.tar.gz"
HISTORICAL = CACHE / "seL4.tar.gz"
CASES = ("historical", "broken", "upstream", "restricted")
DTB = "4b1f3e9ace8bb55daab30269e1de821b0b022ea3e9c8f5f88b12205610c56579"
ORIGINAL = "b041b9512e12d35b71e70be89bf5a30f292f4878f9328a5b165ab193a93f5105"
FIXED = "274d4297c52d7b1401e86a10faad1c494a1f0ee1dba1f1a154fea87fc291b7e1"
CACHE_ERROR = "vcpu.h:160:96: error: expected expression before ')' token"
SHARED = {
    "invocations_all.json": "c4015335e1f1cd06a527976c357b019a41294d06cf94ba724fbd37ef90fbeaee",
    "platform_gen.json": "de0779c6289a06d5b758afd3198b078b24defee79fdd4e06fd3a26d1df5542cf",
}
ENABLED = {
    **SHARED,
    "gen_config.h": "326826452147a0088346dcd7804f86811757821e8e2fc327f3d5e7db5a4f1063",
    "gen_config.json": "198e8726d073fcd60f795fd34559ed47d1ff2398758f1e31428307f38ee97268",
    "kernel_all_pp.c": "63152851e835ffe08326b7ce6003392a5c6dc025e62049880771036ce4bba2db",
    "kernel.elf": "58f1e51cb4fb56af8f211b5916f12eb6cf02812eff46500583d502f4717a8d46",
}
# The SMP-only change moved one interrupt.c line marker in both preprocessed profiles.
OLD_ENABLED = {
    **ENABLED,
    "kernel_all_pp.c": "5950a889fbe6dbf8b29b3f3d949d7dccb4bee22a298f7eff328d73e264b6840e",
}
DISABLED = {
    **SHARED,
    "gen_config.h": "5b96d2916c96330d972616ee65b97dc9b2a890680d85fc6d2c7642de7a05c25c",
    "gen_config.json": "f299514c0c417bbc05a984c396f5675c4d81934d05c0ac8601d289dfb81ff6c9",
    "kernel_all_pp.c": "a0017967a5faa4f2512ad60243187b18caac58282f054ca19444c2dbf9473c10",
    "kernel.elf": "7b06101bb35513b09444fe5d68a03593306b02b983d3a078b491661d2b46506f",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def source_pin(case):
    require(case in CASES, "unknown case")
    if case in ("historical", "broken"):
        return HISTORICAL, OLD_REVISION, OLD_ARCHIVE, ORIGINAL
    return UPSTREAM, REVISION, ARCHIVE, FIXED


def check_result(case, header, code, log, hashes):
    require(header == source_pin(case)[3], f"{case}: unexpected vcpu.h")
    if case == "broken":
        lines = log.splitlines()
        errors = [i for i, line in enumerate(lines) if "error:" in line]
        require(code == 1 and "kernel.elf" not in hashes and len(errors) == 2
                and all(0 < i < len(lines) - 1 and lines[i].endswith(CACHE_ERROR)
                        and lines[i-1].endswith(f"In function '{fn}':")
                        and "SCTLR_NATIVE_USER_CACHE_OPS" in lines[i+1]
                        for i, fn in zip(errors, ("armv_vcpu_boot_init", "vcpu_disable"))),
                "expected both historical vcpu.h failures with cache disabled")
        expected = {key: DISABLED[key] for key in ("gen_config.h", "gen_config.json")}
        expected["kernel_all_pp.c"] = "f9f60fecb14866c77992afc885f951c031f1831c68cd7c1ce4754f2a69d95bba"
    else:
        require(code == 0, f"{case}: build exited {code}")
        expected = {"historical": OLD_ENABLED, "upstream": ENABLED, "restricted": DISABLED}[case]
    for name, digest in expected.items():
        require(hashes.get(name) == digest, f"{case}: unexpected or missing {name}")


def builder():
    endpoint = os.environ.get("DOCKER_HOST")
    if os.environ.get("DOCKER_CONTEXT") or not endpoint:
        endpoint = subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            timeout=15, text=True).strip()
    require(endpoint.startswith("unix://"), "select a trusted local Docker daemon")
    info = json.loads((CACHE / "builder.json").read_text())
    require(info["recipe"] == sha(CLASSIC / "Dockerfile")
            and re.fullmatch("sha256:[a-f0-9]{64}", info["image"]), "repeat ./kuzelan m2.6 setup")
    return info


def sources():
    paths = (ROOT / "kuzelan", SRC / "run.py", SRC / "build.sh", SRC / "test_build.py",
             SRC / "candidate.py", SRC / "probe_guest.py",
             CLASSIC / "Dockerfile", CLASSIC / "sources.json")
    return {str(path.relative_to(ROOT)): sha(path) for path in paths}


def fetch_upstream():
    if UPSTREAM.is_file() and sha(UPSTREAM) == ARCHIVE:
        return
    UPSTREAM.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=UPSTREAM.parent) as tmp:
        archive = Path(tmp) / "seL4.tar.gz"
        url = f"https://codeload.github.com/seL4/seL4/tar.gz/{REVISION}"
        subprocess.run(["curl", "-fsSL", "--proto", "=https", "--retry", "2", url, "-o", archive],
                       check=True, timeout=300)
        require(sha(archive) == ARCHIVE, "unexpected upstream seL4 archive")
        archive.replace(UPSTREAM)


def prepare(inputs):
    lock = json.loads((CLASSIC / "sources.json").read_text())["seL4"]
    require(lock["revision"] == OLD_REVISION and lock["sha256"] == OLD_ARCHIVE, "unexpected M2.6 source pin")
    shutil.copyfile(SRC / "build.sh", inputs / "build.sh")
    qemu = shutil.which("qemu-system-aarch64")
    require(qemu, "install QEMU 11.1.3")
    command = [qemu, "-machine", "virt-8.2,virtualization=on,gic-version=2,dtb-randomness=off,dumpdtb=virt.dtb",
               "-cpu", "cortex-a53", "-accel", "tcg", "-smp", "1", "-m", "2G", "-nodefaults",
               "-display", "none", "-monitor", "none", "-nic", "none", "-serial", "none"]
    subprocess.run(command, cwd=inputs, check=True, timeout=15)
    require(sha(inputs / "virt.dtb") == DTB, "unexpected QEMU device tree, use QEMU 11.1.3")
    return dict(qemu_sha256=sha(Path(qemu)), args=command[1:], dtb=DTB, revision=REVISION, archive=ARCHIVE)


def run_case(case, evidence, inputs, image):
    archive, revision, digest, _ = source_pin(case)
    target = inputs / "seL4.tar.gz"
    shutil.copyfile(archive, target)
    require(sha(target) == digest, f"{case}: unexpected source archive")
    out = evidence / case
    out.mkdir()
    command = ["docker", "run", "--pull=never", "--rm", "--network=none", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{inputs}:/inputs:ro", "-v", f"{out}:/out", "-w", "/tmp",
               image, "bash", "/inputs/build.sh", case]
    with (out / "build.log").open("w") as log:
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=300)
    hashes = {path.name: sha(path) for path in sorted(out.iterdir())}
    header = (out / "header.sha256").read_text().split()[0]
    check_result(case, header, result.returncode, (out / "build.log").read_text(), hashes)
    print(case, hashes.get("kernel.elf", "historical compile failure reproduced"), flush=True)
    return dict(revision=revision, archive=digest, exit=result.returncode, header=header, sha256=hashes)


def check_manifest(record, directory):
    """Equal ELFs alone cannot distinguish the historical edit from pristine upstream."""
    require(record["revision"] == REVISION and record["archive"] == ARCHIVE
            and record["dtb"] == DTB and record["sources"] == sources(), "changed build inputs")
    require(set(record["cases"]) == set(CASES), "unexpected build cases")
    for case, result in record["cases"].items():
        _, revision, digest, _ = source_pin(case)
        require(result["revision"] == revision and result["archive"] == digest,
                f"{case}: wrong kernel source")
        log = (directory / case / "build.log").read_text() if case == "broken" else ""
        check_result(case, result["header"], result["exit"], log, result["sha256"])


def build():
    parent = ROOT / ".evidence/m40-build"
    parent.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=parent))
    print("Evidence", evidence.relative_to(ROOT), flush=True)
    before = sources()
    info = builder()
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        inputs = Path(tmp)
        record = prepare(inputs)
        require(sha(inputs / "build.sh") == before[str((SRC / "build.sh").relative_to(ROOT))],
                "build script changed")
        cases = {case: run_case(case, evidence, inputs, info["image"])
                 for case in CASES}
    require(before == sources(), "source changed during run")
    record.update(sources=before, builder=info, cases=cases)
    check_manifest(record, evidence)
    (evidence / "manifest.json").write_text(json.dumps(record, indent=2) + "\n")
    print("PASS M4.0 source builds and controls. Guest authority and kernel proof remain separate.")
    return evidence


def main():
    parser = argparse.ArgumentParser(prog="./kuzelan m4.0", description=__doc__)
    parser.add_argument("action", choices=("setup", "check", "build", "all"))
    action = parser.parse_args().action
    if action == "setup":
        if not (CACHE / "builder.json").exists() or not HISTORICAL.exists():
            subprocess.run([ROOT / "kuzelan", "m2.6", "setup"], check=True)
        builder()
        require(sha(HISTORICAL) == OLD_ARCHIVE, "repeat ./kuzelan m2.6 setup")
        fetch_upstream()
        return
    subprocess.run([sys.executable, "-B", SRC / "test_build.py"], check=True, timeout=30)
    if action in ("build", "all"):
        directory = build()
        if action == "all":
            import probe_guest
            probe_guest.qualify(directory)


if __name__ == "__main__":
    main()
