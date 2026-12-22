"""Fresh headless replay of the pinned classic AArch64 l4v sessions."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "experiments/m2.7-kernel-proofs/replay"
READER = ROOT / "tools/verification/review_m27.py"
sys.path.insert(0, str(SRC))
from gate import check_control, check_sessions, require

CACHE = ROOT / ".tools/m27"
M26 = ROOT / ".tools/m26"
EVIDENCE = ROOT / ".evidence/m27"
DIST = "https://isabelle.in.tum.de/website-Isabelle2025-2/dist/"
RELEASE = "Isabelle2025-2"
L4V = "3f1683ca0e020a137c9c9ab3873eaecb0f8fa75f"
KERNEL = "6afa59fbcddffdb7029ab5559c10a0cad5caaa74"
C_INPUT = "30d1987d2a700c72b8b50aef0b868cf17e1295ada43024feff13973286ca80ce"
HEADER = "8a0926cac576cd47caed20b82de3bdba53b3f373008a8862a2ce062f49d54648"
UMM = "spec/cspec/AARCH64/umm_types.txt"
HOSTS = {
    ("Darwin", "arm64"): ("macos", "8f187496e295f169952e944745af9e4ae00c9c1cd2ed4cadbcf7d898e444913e"),
    ("Linux", "x86_64"): ("linux", "a20a507bc7c1270d8be96a9f3fbec06345387789d2dc2c4d3df6260d47bfb33c"),
}
REQUIRED = ("ExecSpec", "ASpec", "AInvs", "BaseRefine", "Refine", "Access", "InfoFlow",
            "CKernel", "CSpec", "CBaseRefine", "CRefine", "InfoFlowCBase", "InfoFlowC", "KuzelanAudit")
PROFILES = {
    "local": (4, "-H 1000 --maxheap 4600 --gcpercent 22 --gcthreads 4 --stackspace 64", 1800),
    # The default compressed-pointer Poly/ML runtime has a 16 GiB address space.
    "aws": (12, "-H 3000 --maxheap 12000 --gcthreads 8 --stackspace 64", 8192),
}


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def files(base):
    return {str(p.relative_to(base)): sha(p) for p in sorted(base.rglob("*"))
            if not p.is_symlink() and p.is_file() and "__pycache__" not in p.parts}


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=30).strip()


def releases(host):
    require(host in HOSTS, f"unsupported host {host}")
    os_name, digest = HOSTS[host]
    return {
        "release.tar.gz": (DIST + f"{RELEASE}_{os_name}.tar.gz", digest),
        "polyml.tar.gz": (DIST + "contrib/polyml-5.9.2-2.tar.gz",
                          "67351868c05440d72a514ca60e8ee1d3252b288d746eb7ad236bda5fcaf12272"),
        "l4v.tar.gz": (f"https://codeload.github.com/seL4/l4v/tar.gz/{L4V}",
                       "3cef9a29f3b4024308a82465aa553279d21a9727be1df957d26cc6a23ebe99d3"),
    }


def inputs(setup, probe_only=False):
    host = (platform.system(), platform.machine())
    downloads = releases(host)
    if probe_only:
        checksum = downloads["release.tar.gz"][1]
        require(sha(CACHE / "release.tar.gz") == checksum, "bad Isabelle release")
        return dict(archives={"release.tar.gz": checksum}, isabelle=RELEASE, host=host)
    CACHE.mkdir(parents=True, exist_ok=True)
    for name, (url, checksum) in downloads.items():
        dest = CACHE / name
        if setup and not dest.exists():
            with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
                part = Path(tmp) / name
                subprocess.run(["curl", "--proto", "=https", "--retry", "3", "-fsSL",
                                "--max-time", "3600", "-o", part, url], check=True)
                require(sha(part) == checksum, f"bad download {name}")
                part.replace(dest)
        require(sha(dest) == checksum, f"bad archive {name}")
    kernel = json.loads((ROOT / "experiments/m2.6-classic-boot/sources.json").read_text())["seL4"]
    require(kernel["revision"] == KERNEL and sha(M26 / "seL4.tar.gz") == kernel["sha256"],
            "unexpected M2.6 kernel archive")
    endpoint = os.environ.get("DOCKER_HOST")
    if os.environ.get("DOCKER_CONTEXT") or not endpoint:
        endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    require(endpoint.startswith("unix://"), "select a local Docker daemon")
    base = json.loads((M26 / "builder.json").read_text())
    require(base["recipe"] == sha(ROOT / "experiments/m2.6-classic-boot/Dockerfile") and
            base["image"] == docker("image", "inspect", "--format", "{{.Id}}", "kuzelan-m26:local"),
            "run ./kuzelan m2.6 setup first")
    builder = CACHE / "builder.json"
    recipe = SRC / "Dockerfile"
    if setup:
        subprocess.run(["docker", "build", "-t", "kuzelan-m27:local", "-"],
                       input=recipe.read_bytes(), check=True, timeout=600)
        save(builder, dict(recipe=sha(recipe), base=base["image"],
                           image=docker("image", "inspect", "--format", "{{.Id}}", "kuzelan-m27:local")))
    info = json.loads(builder.read_text())
    require(info["base"] == base["image"] and info["recipe"] == sha(recipe) and
            info["image"] == docker("image", "inspect", "--format", "{{.Id}}", "kuzelan-m27:local"),
            "run ./kuzelan m2.7 setup")
    return dict(archives={name: checksum for name, (_, checksum) in downloads.items()},
                kernel=kernel, l4v=L4V, isabelle=RELEASE, builder=info, host=host)


def run(out, label, args, cwd, env=None, timeout=600, allow_failure=False):
    print(f"{label} → {out / (label + '.log')}", flush=True)
    start = time.monotonic()
    path = out / (label + ".log")
    with path.open("x") as log:
        proc = subprocess.run(args, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                              timeout=timeout)
    save(out / (label + ".json"), dict(command=list(map(str, args)), exit=proc.returncode,
         elapsed_s=round(time.monotonic() - start, 2), sha256=sha(path)))
    data = path.read_text(errors="replace")
    if not allow_failure and proc.returncode:
        raise ValueError(f"{label} exit {proc.returncode}\n{data[-1600:]}")
    return data, proc.returncode


def generate(out, image, stage):
    work = out / "work"
    run(out, stage, ["docker", "run", "--rm", "--pull=never", "--network=none", "--cap-drop=ALL",
         "--security-opt=no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
         "-v", f"{work}:/out", "-v", f"{out / 'archives'}:/inputs:ro", "-v", f"{SRC}:/runner:ro",
         image, "bash", "/runner/generate.sh", stage], ROOT)
    require(sha(work / "kernel_all.c_pp") == C_INPUT and sha(work / "gen_config.h") == HEADER,
            "M2.6 BCM2711 proof input mismatch")
    target = out if stage == "prepare" else out / "l4v"
    archive = work / ("repo.tar" if stage == "prepare" else "generated.tar")
    subprocess.run(["tar", "xf", archive, "-C", target], check=True)


def environment(out, profile):
    threads, ml, java = PROFILES[profile]
    home = out / "home"
    home.mkdir()
    tool = out / (RELEASE + (".app" if sys.platform == "darwin" else "")) / "bin/isabelle"
    env = dict(HOME=str(home), USER_HOME=str(home), PATH="/usr/bin:/bin:/usr/sbin:/sbin",
               LANG="en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8",
               USER="kuzelan", KUZELAN_L4V=str(out / "l4v"), L4V_ARCH="AARCH64", L4V_PLAT="bcm2711")
    subprocess.run(["tar", "xzf", CACHE / "release.tar.gz", "-C", out], check=True)
    user = Path(subprocess.check_output([tool, "getenv", "-b", "ISABELLE_HOME_USER"],
                                        env=env, text=True).strip())
    require(user.resolve().is_relative_to(home), "Isabelle user directory escaped private tree")
    etc = user / "etc"
    etc.mkdir(parents=True, exist_ok=True)
    # Canonicalise symbolic file names such as umm_heap/$L4V_ARCH in
    # Isabelle's session source index and its PIDE consumer alike.
    (etc / "settings").write_text('isabelle_directory "$KUZELAN_L4V"\n'
                                  f'ML_OPTIONS="{ml}"\n'
                                  f'ISABELLE_TOOL_JAVA_OPTIONS="-Djava.awt.headless=true -Xms256m -Xmx{java}m -Xss16m"\n')
    # ROOT requests PDFs even for Word_Lib. Leave all session and proof options
    # intact and request zero typeset variants of their supplementary manuals.
    (etc / "preferences").write_text(f'threads = {threads}\ndocument_variants = ""\n')
    run(out, "settings", [tool, "getenv", "ISABELLE_HOME_USER", "ML_PLATFORM", "ML_OPTIONS",
                          "L4V_ARCH", "L4V_PLAT"], out, env)
    return tool, env


def probe_theory(label):
    # Exercise the actual exporter and skip detector in HOL without importing l4v.
    audit = (SRC / "audit/KuzelanAudit.thy").read_text()
    body, separator, _ = audit.partition("ML_val")
    require(separator and "fun kuzelan_audit " in body, "missing audit implementation")
    theory = 'theory KuzelanProbe imports Main begin\n' + body.split("begin\n", 1)[1]
    if label == "skipped":
        proof = r'ML_val \<open>kuzelan_audit @{context} [("probe", Skip_Proof.make_thm @{theory} @{prop False})]\<close>'
    elif label == "admitted":
        proof = 'lemma probe: "False" sorry'
    elif label == "negative":
        proof = 'lemma probe: "False" by (rule TrueI)'
    else:
        require(label in ("positive", "restored"), "unknown probe")
        proof = ('lemma probe: "True" by (rule TrueI)\n'
                 r'ML_val \<open>kuzelan_audit @{context} [("probe", Proof_Context.get_thm @{context} "probe")]\<close>')
    return theory + proof + "\nend\n"


def probes(out, tool, env):
    probe = out / "probe"
    probe.mkdir()
    (probe / "ROOT").write_text("session KuzelanProbe = HOL +\n  theories KuzelanProbe\n")
    for label in ("positive", "negative", "admitted", "skipped", "restored"):
        source = probe_theory(label)
        (probe / (label + ".txt")).write_text(source)
        (probe / "KuzelanProbe.thy").write_text(source)
        result = run(out, label, [tool, "build", "-c", "-v", "-o", "quick_and_dirty=false",
                                  "-o", "skip_proofs=false", "-d", probe, "KuzelanProbe"],
                     probe, env, timeout=1800, allow_failure=True)
        if label in ("negative", "admitted", "skipped"):
            check_control(*result, label)
        else:
            check_sessions(*result, ("KuzelanProbe",))


def tool_inputs():
    return dict(launcher=sha(ROOT / "kuzelan"), runner=sha(Path(__file__)),
                reader=sha(READER), sources=files(SRC))


def replay(info, probe_only):
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(dir=EVIDENCE, prefix="probe-" if probe_only else "all-"))
    print(f"Evidence {out}", flush=True)
    tools = tool_inputs()
    info.update(tools)
    save(out / "manifest.json", info)
    tool, env = environment(out, info["profile"])
    probes(out, tool, env)
    sys.path.insert(0, str(READER.parent))
    import review_m27
    if probe_only:
        review_m27.check_databases(out, (("KuzelanProbe",),), info["host"])
        require(tool_inputs() == tools, "replay tools changed")
        print("HOL export verified. False goal, sorry and skip-proof dependency rejected.")
        return
    work = out / "work"
    work.mkdir()
    archives = out / "archives"
    archives.mkdir()
    for name in ("l4v.tar.gz", "polyml.tar.gz"):
        shutil.copyfile(CACHE / name, archives / name)
    shutil.copyfile(M26 / "seL4.tar.gz", archives / "seL4.tar.gz")
    image = info["builder"]["image"]
    generate(out, image, "prepare")
    repo = out / "l4v"
    c_input = repo / "spec/cspec/c/build/AARCH64/kernel_all.c_pp"
    require(sha(c_input) == C_INPUT, "wrong C parser input")
    umm_env = dict(env, ISABELLE_TOOL=str(tool), ISABELLE_PROCESS=str(tool.parent / "isabelle-process"))
    umm = run(out, "umm", [sys.executable, "-B", "spec/cspec/mk_umm_types.py", "--root", ".",
                           c_input, work / "umm_types.txt"], repo, umm_env, timeout=14400)
    check_sessions(*umm, ("CParser", "UmmTypes"))
    generate(out, image, "finish")
    require(sha(c_input) == C_INPUT, "wrong C refinement input")
    before = files(repo)
    # install_C_file independently emits the C type layout during CKernel.
    require(not os.path.lexists(repo / UMM), "unexpected existing type layout")
    before[UMM] = sha(work / "umm_types.txt")
    save(out / "theory-inputs.json", before)
    threads = PROFILES[info["profile"]][0]
    result = run(out, "replay", [tool, "build", "-v", "-b", "-j1", "-o", f"threads={threads}",
                 "-o", "document=false", "-o", "quick_and_dirty=false", "-o", "skip_proofs=false",
                 "-d", repo, "-d", SRC / "audit", *REQUIRED], repo, env, timeout=86400)
    check_sessions(*result, REQUIRED)
    review_m27.check_shortcuts(result[0])
    statements = review_m27.check_databases(out, review_m27.GROUPS, info["host"])
    require(files(repo) == before, "upstream inputs changed during replay")
    require(tool_inputs() == tools, "replay tools changed")
    require(statements, "missing audit statements")
    save(out / "verified.json", dict(checked=REQUIRED, audit=statements, c_sha256=sha(c_input),
                                     log_sha256=sha(out / "replay.log")))


def main():
    if sys.argv[1:2] == ["aws"]:
        controller = str(ROOT / "tools/aws/m27_aws.py")
        os.execv(sys.executable, [sys.executable, "-B", controller, *sys.argv[2:]])
    parser = argparse.ArgumentParser(prog="./kuzelan m2.7", description=__doc__,
                                     epilog="Optional AWS controller: ./kuzelan m2.7 aws --help")
    parser.add_argument("action", choices=("setup", "check", "probe", "all"))
    parser.add_argument("--aws-worker", action="store_true", help="internal Linux replay profile")
    args = parser.parse_args()
    action = args.action
    if action in ("check", "all"):
        for test in (SRC / "test_gate.py", ROOT / "tools/verification/test_review_m27.py"):
            subprocess.run([sys.executable, "-B", test], cwd=ROOT, check=True)
    if action == "check":
        return
    info = inputs(action == "setup", action == "probe")
    info["profile"] = "aws" if args.aws_worker else "local"
    if args.aws_worker:
        require(ROOT == Path("/opt/kuzelan") and info["host"] == ("Linux", "x86_64"), "wrong worker")
        info["run"] = (ROOT / "run-id").read_text().strip()
        require(re.fullmatch(r"kuzelan-[a-f0-9]{20}", info["run"]), "bad run identifier")
    if action != "setup":
        replay(info, action == "probe")
    print(f"PASS m2.7 {action}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL: {exc}")
