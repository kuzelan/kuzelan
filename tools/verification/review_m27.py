"""Offline consistency review of an M2.7 output directory, never a proof replay."""

import argparse
import ctypes
import ctypes.util
import hashlib
import json
from pathlib import Path
import re
import runpy
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "experiments/m2.7-kernel-proofs/run.py"
runner = runpy.run_path(str(RUNNER))
check_control = runner["check_control"]
check_sessions = runner["check_sessions"]
require = runner["require"]
sha = runner["sha"]
GROUPS = (runner["REQUIRED"], ("Word_Lib", "Simpl-VCG", "CParser", "UmmTypes"), ("KuzelanProbe",))
PROBE_FAILURES = ("negative", "admitted", "skipped")
FACTS = ("kernel_m.seL4_fastpath_refinement", "kernel_m.true_fp_refinement",
         "Syscall_AC.call_kernel_integrity", "Syscall_AC.call_kernel_pas_refined",
         "valid_initial_state_C.xnonleakage_C", "init_C_layout.Init_C_non_empty")

# Pinned proof/ROOT and spec/ROOT declare duplicate entry points under
# unsafe options. Only the conditional copies should be skipped.
SHORTCUTS = (
    ("AInvs", ("AInvsToplevel_AI",), "SKIP_AINVS_PROOFS"),
    ("AInvs", ("AInvsToplevel_AI",), "AINVS_QUICK_AND_DIRTY"),
    ("CKernel", ("Kernel_C",), "SORRY_MODIFIES_PROOFS"),
    ("CSpec", ("Substitute",), "SORRY_MODIFIES_PROOFS"),
    ("CSpec", ("KernelInc_C",), "SORRY_BITFIELD_PROOFS"),
    ("CBaseRefine", ("L4VerifiedLinks", "Include_C"), "SKIP_DUPLICATED_PROOFS"),
    ("CRefine", ("Refine_C",), "CREFINE_QUICK_AND_DIRTY"),
    ("InfoFlowCBase", ("Include_IF_C",), "SKIP_DUPLICATED_PROOFS"),
    ("Refine", ("RefineToplevel_R",), "REFINE_QUICK_AND_DIRTY"),
    ("Refine", ("RefineToplevel_R",), "SKIP_REFINE_PROOFS"),
)


def check_shortcuts(log):
    skipped = [s for s in log.splitlines() if s.startswith("Skipping theories ")]
    expected = []
    finished = set(re.findall(r"^(\S+): theory (\S+) 100% ", log, re.M))
    for session, names, flag in SHORTCUTS:
        quoted = ", ".join(f'"{n}"' for n in names)
        expected.append(f"Skipping theories {quoted} (undefined {flag})")
        for name in names:
            require((session, f"{session}.{name}") in finished, "missing full theory " + name)
    require(sorted(skipped) == sorted(expected), "unexpected conditional theory selection")


def check_manifest(manifest):
    releases = runner["releases"](tuple(manifest["host"]))
    require(manifest["isabelle"] == runner["RELEASE"] and
            manifest["archives"] == {k: v[1] for k, v in releases.items()}, "wrong prover or archive")
    kernel = json.loads((ROOT / "experiments/m2.6-classic-boot/sources.json").read_text())["seL4"]
    require(manifest["kernel"] == kernel and kernel["revision"] == runner["KERNEL"] and
            manifest["l4v"] == runner["L4V"], "wrong revision")
    require(manifest.get("launcher") == sha(ROOT / "kuzelan") and
            manifest["runner"] == sha(RUNNER) and manifest["reader"] == sha(Path(__file__)) and
            manifest["sources"] == runner["files"](runner["SRC"]), "runner sources changed")
    builder = manifest["builder"]
    require(builder["recipe"] == sha(runner["SRC"] / "Dockerfile") and all(
        re.fullmatch("sha256:[a-f0-9]{64}", builder[k]) for k in ("base", "image")), "invalid builder")


def check_command(label, cmd, manifest, out):
    bundle = runner["RELEASE"] + (".app" if manifest["host"][0] == "Darwin" else "")
    replay = out.parents[2] / runner["SRC"].relative_to(ROOT)
    tool = str(out / bundle / "bin/isabelle")
    if label in ("positive", *PROBE_FAILURES, "restored"):
        expected = [tool, "build", "-c", "-v", "-o", "quick_and_dirty=false",
                    "-o", "skip_proofs=false", "-d", str(out / "probe"), "KuzelanProbe"]
    elif label == "settings":
        expected = [tool, "getenv", "ISABELLE_HOME_USER", "ML_PLATFORM", "ML_OPTIONS",
                    "L4V_ARCH", "L4V_PLAT"]
    elif label == "umm":
        require(Path(cmd[0]).name.startswith("python"), "unexpected interpreter")
        expected = [cmd[0], "-B", "spec/cspec/mk_umm_types.py", "--root", ".",
                    str(out / "l4v/spec/cspec/c/build/AARCH64/kernel_all.c_pp"),
                    str(out / "work/umm_types.txt")]
    elif label in ("prepare", "finish"):
        require(re.fullmatch(r"\d+:\d+", cmd[8]), "invalid builder uid")
        expected = ["docker", "run", "--rm", "--pull=never", "--network=none", "--cap-drop=ALL",
                    "--security-opt=no-new-privileges", "--user", cmd[8],
                    "-v", f"{out}/work:/out", "-v", f"{out}/archives:/inputs:ro",
                    "-v", f"{replay}:/runner:ro", manifest["builder"]["image"],
                    "bash", "/runner/generate.sh", label]
    else:
        require(label == "replay", "unrecognised stage")
        threads = runner["PROFILES"][manifest["profile"]][0]
        expected = [tool, "build", "-v", "-b", "-j1", "-o", f"threads={threads}", "-o", "document=false",
                    "-o", "quick_and_dirty=false", "-o", "skip_proofs=false", "-d", str(out / "l4v"),
                    "-d", str(replay / "audit"), *runner["REQUIRED"]]
    require(cmd == expected, f"unexpected {label} command")


# Isabelle2025-2 selects its default compressed-pointer Poly/ML runtime
# when ML_PLATFORM is empty. Bind the session directory to that exact build.
RUNTIMES = {
    ("Darwin", "arm64"): "polyml-5.9.2_arm64_32-darwin",
    ("Linux", "x86_64"): "polyml-5.9.2_x86_64_32-linux",
}


def decompress(frame, size):
    """One zstd frame. Never allocate from untrusted frame metadata."""
    require(0 < len(frame) <= size <= 1 << 20, "invalid zstd frame size")
    library = ctypes.util.find_library("zstd")
    require(library, "libzstd required to check compressed Isabelle sources")
    zstd = ctypes.CDLL(library)
    zstd.ZSTD_findFrameCompressedSize.argtypes = (ctypes.c_char_p, ctypes.c_size_t)
    zstd.ZSTD_findFrameCompressedSize.restype = ctypes.c_size_t
    require(zstd.ZSTD_findFrameCompressedSize(frame, len(frame)) == len(frame), "bad zstd frame")
    zstd.ZSTD_decompress.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t)
    zstd.ZSTD_decompress.restype = ctypes.c_size_t
    buf = ctypes.create_string_buffer(size)
    require(zstd.ZSTD_decompress(buf, size, frame, len(frame)) == size, "wrong zstd content size")
    return buf.raw


def check_source(db, session, filename, expected):
    """Match the prover's own source index to the independently measured file."""
    require(0 < len(expected) <= 1 << 20, "unexpected source size")
    rows = db.execute(
        "SELECT session_name, name, digest, compressed, substr(body, 1, ?) "
        "FROM isabelle_sources WHERE name=? OR name GLOB ? LIMIT 2",
        (len(expected) + 1, filename.name, "*/" + filename.name)).fetchall()
    require(len(rows) == 1 and rows[0][:2] == (session, str(filename)),
            f"missing, misplaced or ambiguous {session} source {filename.name}")
    _, _, digest, compressed, body = rows[0]
    require(compressed in (0, 1) and isinstance(body, bytes) and 0 < len(body) <= len(expected),
            f"invalid {session} source encoding")
    raw = decompress(body, len(expected)) if compressed else body
    # SHA-1 is the Isabelle source index field. Check actual bytes as well.
    require(raw == expected and hashlib.sha1(raw).hexdigest() == digest,
            f"wrong {session} source {filename.name}")


def audit_export(db, session, names):
    rows = db.execute(
        "SELECT session_name, theory_name, executable, compressed, substr(body,1,1048577) "
        "FROM isabelle_exports WHERE name='kuzelan/audit.tsv' LIMIT 2").fetchall()
    require(len(rows) == 1 and rows[0][:4] == (session, session + "." + session, 0, 0),
            f"missing or malformed {session} export")
    body = rows[0][4]
    require(isinstance(body, bytes) and len(body) <= 1 << 20 and body.endswith(b"\n"),
            "incomplete audit export")
    lines = body.decode("utf-8")[:-1].split("\n")
    require(len(lines) == len(names), "wrong number of audited facts")
    facts = []
    for name, line in zip(names, lines):
        fields = line.split("\t")
        require(len(fields) == 3 and fields[0] == name, "wrong audited fact")
        _, dependencies, prop = fields
        oracles = [] if dependencies == "-" else dependencies.split(", ")
        require(oracles == sorted(set(oracles)) and all(
            re.fullmatch(r"[\w.']+", n) and n.split(".")[-1] != "skip_proof" for n in oracles),
            "invalid or skipped oracle")
        require(prop.strip() and prop.isprintable(), "invalid proposition")
        facts.append(dict(name=name, proposition=prop, oracles=oracles,
                          sha256=hashlib.sha256(prop.encode()).hexdigest()))
    return facts


def check_databases(out, groups, host, original=None):
    original = original or out
    logs = out / "home/.isabelle" / runner["RELEASE"] / "heaps" / RUNTIMES[host] / "log"
    audit = None
    used = set()
    for group in groups:
        builds = set()
        for session in group:
            records = list((out / "home").glob(f".isabelle/*/heaps/*/log/{session}.db"))
            expected = logs / f"{session}.db"
            require(records == [expected] and expected.resolve() == expected and expected.is_file(),
                    f"missing, misplaced or ambiguous {session} database")
            db = sqlite3.connect(expected.as_uri() + "?mode=ro&immutable=1", uri=True)
            try:
                db.execute("PRAGMA trusted_schema=OFF")
                db.set_progress_handler(lambda: 1, 100000)
                row = db.execute("SELECT session_name, return_code, uuid FROM isabelle_session_info LIMIT 2").fetchall()
                require(len(row) == 1 and row[0][:2] == (session, 0) and row[0][2], f"invalid {session} result")
                builds.add(row[0][2])
                if session in ("CKernel", "UmmTypes"):
                    path = Path("l4v/spec/cspec/c/build/AARCH64/kernel_all.c_pp")
                    require(sha(out / path) == runner["C_INPUT"], "wrong C for source comparison")
                    check_source(db, session, original / path, (out / path).read_bytes())
                elif session == "KuzelanAudit":
                    src = runner["SRC"] / "audit/KuzelanAudit.thy"
                    path = original.parents[2] / src.relative_to(ROOT)
                    check_source(db, session, path, src.read_bytes())
                    audit = audit_export(db, session, FACTS)
                elif session == "KuzelanProbe":
                    check_source(db, session, original / "probe/KuzelanProbe.thy",
                                 runner["probe_theory"]("restored").encode())
                    probe, = audit_export(db, session, ("probe",))
                    require(probe["proposition"] == "True" and not probe["oracles"], "wrong probe result")
            except sqlite3.Error as exc:
                raise ValueError(f"bad session database for {session}") from exc
            finally:
                db.close()
        require(len(builds) == 1 and builds.isdisjoint(used), "mixed or reused build records")
        used.update(builds)
    return audit


def original_path(out, manifest, run):
    if run is None:
        require(manifest["profile"] == "local" and "run" not in manifest, "expected a local replay")
        return out
    require(re.fullmatch(r"kuzelan-[0-9a-f]{20}", run) and manifest.get("run") == run and
            manifest["profile"] == "aws" and manifest["host"] == ["Linux", "x86_64"] and
            re.fullmatch(r"all-[a-z0-9_]{8}", out.name), "wrong remote run")
    return Path("/opt/kuzelan/.evidence/m27") / out.name


def review(out, run=None):
    out = out.resolve()

    def read(name):
        return json.loads((out / f"{name}.json").read_text())

    def log(label):
        row = read(label)
        check_command(label, row["command"], manifest, original)
        path = out / f"{label}.log"
        require(row["sha256"] == sha(path), f"{label} log changed")
        require(row["exit"] == (1 if label in PROBE_FAILURES else 0), f"bad exit for {label}")
        return path.read_text(), row["exit"]

    manifest = read("manifest")
    check_manifest(manifest)
    original = original_path(out, manifest, run)
    settings = log("settings")[0].splitlines()
    threads, ml, java = runner["PROFILES"][manifest["profile"]]
    etc = out / "home/.isabelle" / runner["RELEASE"] / "etc"
    require((etc / "preferences").read_text() == f'threads = {threads}\ndocument_variants = ""\n'
            and (etc / "settings").read_text() == (
                'isabelle_directory "$KUZELAN_L4V"\n'
                f'ML_OPTIONS="{ml}"\n'
                f'ISABELLE_TOOL_JAVA_OPTIONS="-Djava.awt.headless=true -Xms256m -Xmx{java}m -Xss16m"\n'),
            "unexpected prover preferences or settings")
    require(settings == [f"ISABELLE_HOME_USER={original}/home/.isabelle/{runner['RELEASE']}",
                         "ML_PLATFORM=", "ML_OPTIONS=" + ml, "L4V_ARCH=AARCH64", "L4V_PLAT=bcm2711"],
            "wrong settings")
    for label in ("positive", *PROBE_FAILURES, "restored"):
        require((out / "probe" / (label + ".txt")).read_bytes() == runner["probe_theory"](label).encode(),
                "wrong " + label + " probe source")
        if label in PROBE_FAILURES:
            check_control(*log(label), label)
        else:
            check_sessions(*log(label), ("KuzelanProbe",))
    print("HOL, sorry and skipped-proof controls confirmed, exits 0/1/1/1/0")
    log("prepare")
    repo = out / "l4v"
    require(sha(out / "work/gen_config.h") == runner["HEADER"], "wrong BCM2711 configuration")
    for path in [out / "work/kernel_all.c_pp", repo / "spec/cspec/c/build/AARCH64/kernel_all.c_pp"]:
        require(sha(path) == runner["C_INPUT"], "wrong C input")
    print("BCM2711 C and header match M2.6")
    check_sessions(*log("umm"), ("CParser", "UmmTypes"))
    log("finish")
    require(sha(repo / runner["UMM"]) == sha(out / "work/umm_types.txt"), "different type layouts")
    require(read("theory-inputs") == runner["files"](repo), "proof inputs changed")
    result = read("verified")
    expected = runner["REQUIRED"]
    require(result["checked"] == list(expected) and result["c_sha256"] == runner["C_INPUT"]
            and result["log_sha256"] == sha(out / "replay.log"), "inconsistent completion record")
    replay, status = log("replay")
    check_sessions(replay, status, expected)
    check_shortcuts(replay)
    audit = check_databases(out, GROUPS, tuple(manifest["host"]), original)
    require(audit and result["audit"] == audit, "audit disagrees with session export")
    print("Matched both C records, audit source and six exported propositions")
    print("Consistent", manifest["profile"], "record for", ", ".join(expected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--run", help="expected remote run ID for a transferred proof directory")
    try:
        args = parser.parse_args()
        review(args.directory, args.run)
    except (ValueError, OSError, KeyError, IndexError, TypeError) as error:
        sys.exit(f"INCOMPLETE OR INVALID: {error}")
