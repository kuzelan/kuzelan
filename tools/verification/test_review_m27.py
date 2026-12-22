"""Offline checks for the replay reader using synthetic records."""

import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import review_m27


class ProofOptions(unittest.TestCase):
    def test_manifest_requires_dispatcher_and_runner(self):
        host = ("Linux", "x86_64")
        runner = review_m27.runner
        classic = review_m27.ROOT / "experiments/m2.6-classic-boot/sources.json"
        image = "sha256:" + "a" * 64
        manifest = dict(host=host, isabelle=runner["RELEASE"], l4v=runner["L4V"],
                        kernel=json.loads(classic.read_text())["seL4"],
                        archives={key: value[1] for key, value in runner["releases"](host).items()},
                        builder=dict(base=image, image=image, recipe=review_m27.sha(runner["SRC"] / "Dockerfile")),
                        **runner["tool_inputs"]())
        review_m27.check_manifest(manifest)
        for field in ("launcher", "runner"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "runner sources changed"):
                review_m27.check_manifest({**manifest, field: "0" * 64})

    def test_probe_commands_must_disable_shortcuts(self):
        out = Path("/work/kuzelan/.evidence/m27/all-01234567")
        manifest = dict(host=["Linux", "x86_64"], profile="local")
        cmd = [str(out / "Isabelle2025-2/bin/isabelle"), "build", "-c", "-v",
               "-o", "quick_and_dirty=false", "-o", "skip_proofs=false",
               "-d", str(out / "probe"), "KuzelanProbe"]
        for label in ("positive", "negative", "admitted", "skipped", "restored"):
            review_m27.check_command(label, cmd, manifest, out)
            for i in (5, 7):
                modified = cmd.copy()
                modified[i] = cmd[i].replace("false", "true")
                with self.subTest(label=label, i=i), self.assertRaises(ValueError):
                    review_m27.check_command(label, modified, manifest, out)

    def test_conditional_copies_excluded_and_ordinary_theories_finished(self):
        disabled = []
        completed = set()
        for session, names, flag in review_m27.SHORTCUTS:
            disabled.append("Skipping theories " + ", ".join(map(json.dumps, names)) +
                            f" (undefined {flag})")
            completed.update(f"{session}: theory {session}.{name} 100% (1.0s)" for name in names)
        lines = disabled + sorted(completed)
        review_m27.check_shortcuts("\n".join(lines))
        for n in range(len(lines)):
            with self.subTest(line=lines[n]), self.assertRaises(ValueError):
                review_m27.check_shortcuts("\n".join(lines[:n] + lines[n+1:]))
        with self.assertRaises(ValueError):
            review_m27.check_shortcuts("\n".join(lines + ['Skipping theories "unexpected"']))

    def test_generator_mount_matches_checkout(self):
        out = Path("/opt/kuzelan/.evidence/m27/all-01234567")
        manifest = dict(host=["Linux", "x86_64"], builder={"image": "builder"})
        mount = "/opt/kuzelan/experiments/m2.7-kernel-proofs/replay:/runner:ro"
        for stage in ("prepare", "finish"):
            cmd = ["docker", "run", "--rm", "--pull=never", "--network=none", "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--user", "1000:1000",
                   "-v", f"{out}/work:/out", "-v", f"{out}/archives:/inputs:ro",
                   "-v", mount, "builder", "bash", "/runner/generate.sh", stage]
            review_m27.check_command(stage, cmd, manifest, out)
            cmd[cmd.index(mount)] = "/tmp/other:/runner:ro"
            with self.assertRaisesRegex(ValueError, "unexpected"):
                review_m27.check_command(stage, cmd, manifest, out)

    def test_local_command_scope(self):
        out = Path("/work/kuzelan/.evidence/m27/all-01234567")
        manifest = dict(host=["Linux", "x86_64"], profile="local")
        cmd = [f"{out}/Isabelle2025-2/bin/isabelle", "build", "-v", "-b", "-j1",
               "-o", "threads=4", "-o", "document=false", "-o", "quick_and_dirty=false",
               "-o", "skip_proofs=false", "-d", f"{out}/l4v", "-d", "/work/kuzelan/experiments/m2.7-kernel-proofs/replay/audit",
               "ExecSpec", "ASpec", "AInvs", "BaseRefine", "Refine", "Access", "InfoFlow",
               "CKernel", "CSpec", "CBaseRefine", "CRefine", "InfoFlowCBase", "InfoFlowC", "KuzelanAudit"]
        review_m27.check_command("replay", cmd, manifest, out)
        for old, new in (("quick_and_dirty=false", "quick_and_dirty=true"),
                         ("skip_proofs=false", "skip_proofs=true"),
                         ("InfoFlowC", "InfoFlowCBase"), (cmd[0], "/tmp/isabelle"),
                         (f"{out}/l4v", "/work/kuzelan/.evidence/m27/all-98765432/l4v")):
            modified = [new if arg == old else arg for arg in cmd]
            with self.subTest(arg=new), self.assertRaises(ValueError):
                review_m27.check_command("replay", modified, manifest, out)

    def test_remote_record_requires_matching_run(self):
        run = "kuzelan-" + "a" * 20
        out = Path("/work/retrieved/.evidence/m27/all-01234567")
        manifest = dict(host=["Linux", "x86_64"], profile="aws", run=run)
        self.assertEqual(review_m27.original_path(out, manifest, run),
                         Path("/opt/kuzelan/.evidence/m27/all-01234567"))
        self.assertEqual(review_m27.original_path(out, {"profile": "local"}, None), out)
        for name, changes, expected in (
                (out, {}, None), (out, {}, "kuzelan-" + "b" * 20),
                (out, {"host": ["Darwin", "arm64"]}, run), (out, {"profile": "local"}, run),
                (out, {"profile": "local"}, None), (out.with_name("probe-01234567"), {}, run)):
            with self.subTest(name=name, changes=changes, expected=expected), self.assertRaises(ValueError):
                review_m27.original_path(name, manifest | changes, expected)


class SessionEvidence(unittest.TestCase):
    groups = (("KuzelanProbe",), ("Word_Lib", "UmmTypes"),
              ("CBaseRefine", "InfoFlowC", "CKernel", "KuzelanAudit"))
    identifiers = tuple(f"00000000-0000-4000-8000-{i:012d}" for i in range(3))
    kernel = b"A" * 128
    frame = bytes.fromhex("28b52ffd208045000010414101003b0558")  # zstd of kernel
    report = "".join(name + "\t-\tconditional statement\n" for name in review_m27.FACTS).encode()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name).resolve() / ".evidence/m27/all-12345678"
        self.kernel_file = self.out / "l4v/spec/cspec/c/build/AARCH64/kernel_all.c_pp"
        self.kernel_file.parent.mkdir(parents=True)
        self.kernel_file.write_bytes(self.kernel)
        pin = patch.dict(review_m27.runner, C_INPUT=hashlib.sha256(self.kernel).hexdigest())
        pin.start()
        self.addCleanup(pin.stop)
        self.logs = self.out / "home/.isabelle/Isabelle2025-2/heaps/polyml-5.9.2_x86_64_32-linux/log"
        self.logs.mkdir(parents=True)
        for group, identifier in zip(self.groups, self.identifiers):
            for name in group:
                db = sqlite3.connect(self.logs / f"{name}.db")
                with db:
                    db.execute("CREATE TABLE isabelle_session_info(session_name TEXT, return_code INTEGER, uuid TEXT)")
                    db.execute("INSERT INTO isabelle_session_info VALUES (?,?,?)", (name, 0, identifier))
                    self.source_and_export(db, name)
                db.close()

    def source_and_export(self, db, name):
        if name in ("CKernel", "UmmTypes"):
            path, raw, body = self.kernel_file, self.kernel, self.frame
        elif name == "KuzelanProbe":
            path = self.out / "probe/KuzelanProbe.thy"
            raw = body = review_m27.runner["probe_theory"]("restored").encode()
        elif name == "KuzelanAudit":
            src = review_m27.runner["SRC"] / "audit/KuzelanAudit.thy"
            path = self.out.parents[2] / src.relative_to(review_m27.ROOT)
            raw = body = src.read_bytes()
        else:
            return
        db.execute("CREATE TABLE isabelle_sources(session_name,name,digest,compressed,body)")
        db.execute("INSERT INTO isabelle_sources VALUES (?,?,?,?,?)",
                   (name, str(path), hashlib.sha1(raw).hexdigest(), int(body != raw), body))
        if name in ("KuzelanProbe", "KuzelanAudit"):
            db.execute("CREATE TABLE isabelle_exports(session_name,theory_name,name,executable,compressed,body)")
            db.execute("INSERT INTO isabelle_exports VALUES (?,?,?,0,0,?)",
                       (name, name + "." + name, "kuzelan/audit.tsv",
                        self.report if name == "KuzelanAudit" else b"probe\t-\tTrue\n"))

    def check(self, host=("Linux", "x86_64"), extra=()):
        return review_m27.check_databases(self.out, self.groups + extra, host)

    def corrupt(self, session, query, params=()):
        path = self.logs / (session + ".db")
        before = path.read_bytes()
        db = sqlite3.connect(path)
        with db:
            db.execute(query, params)
        db.close()
        with self.subTest(session=session, query=query, params=params), self.assertRaises(ValueError):
            self.check()
        path.write_bytes(before)

    def test_require_each_exact_source(self):
        for name in ("UmmTypes", "CKernel", "KuzelanAudit", "KuzelanProbe"):
            self.corrupt(name, "DELETE FROM isabelle_sources")
            self.corrupt(name, "INSERT INTO isabelle_sources SELECT * FROM isabelle_sources")
            for change in ("session_name='Other'", "name='/elsewhere'||name", "digest='other'",
                           "compressed=2", "body=zeroblob(1048577)"):
                self.corrupt(name, "UPDATE isabelle_sources SET " + change)
        changed = b"B" * len(self.kernel)
        self.corrupt("CKernel", "UPDATE isabelle_sources SET body=?, digest=?, compressed=0",
                     (changed, hashlib.sha1(changed).hexdigest()))

    def test_bounded_zstd(self):
        for bad in (self.frame[:-1], self.frame * 2, b"wrong data"):
            self.corrupt("UmmTypes", "UPDATE isabelle_sources SET body=?", (bad,))
        for size in (len(self.kernel) - 1, len(self.kernel) + 1):
            with self.assertRaises(ValueError):
                review_m27.decompress(self.frame, size)

    def test_require_audit_export(self):
        name = "KuzelanAudit"
        self.corrupt(name, "DELETE FROM isabelle_exports")
        self.corrupt(name, "INSERT INTO isabelle_exports SELECT * FROM isabelle_exports")
        self.corrupt(name, "UPDATE isabelle_exports SET theory_name='Other'")
        for bad in (self.report[:-1], self.report + self.report,
                    self.report.replace(b"conditional statement", b""),
                    self.report.replace(b"kernel_m.", b"other."),
                    self.report.replace(b"\t-\t", b"\tPure.skip_proof\t")):
            self.corrupt(name, "UPDATE isabelle_exports SET body=?", (bad,))
        self.corrupt("KuzelanProbe", "UPDATE isabelle_exports SET body=?", (b"probe\t-\tFalse\n",))

    def test_reject_wrong_release(self):
        release = self.logs.parents[2]
        release.rename(release.with_name("IsabelleOther"))
        with self.assertRaises(ValueError):
            self.check()

    def test_require_host_runtime(self):
        runtime = self.logs.parent
        runtime.rename(runtime.with_name("polyml-5.9.2_arm64_32-darwin"))
        with self.assertRaises(ValueError):
            self.check()
        self.check(host=("Darwin", "arm64"))

    def test_reject_ambiguous_database_and_links(self):
        original = self.logs / "InfoFlowC.db"
        other = self.logs.parents[1] / "other/log/InfoFlowC.db"
        other.parent.mkdir(parents=True)
        other.write_bytes(original.read_bytes())
        with self.assertRaises(ValueError):
            self.check()
        target = self.out / "alternate.db"
        other.rename(target)
        original.unlink()
        original.symlink_to(target)
        with self.assertRaises(ValueError):
            self.check()

    def test_complete_groups(self):
        facts = self.check()
        self.assertEqual([f["name"] for f in facts], list(review_m27.FACTS))
        self.assertEqual(facts[0]["sha256"], hashlib.sha256(b"conditional statement").hexdigest())

    def test_reject_inconsistent_session(self):
        db = sqlite3.connect(self.logs / "CBaseRefine.db")
        self.addCleanup(db.close)
        for name, code, uuid in (("CBaseRefine", 143, self.identifiers[2]),
                                 ("CBaseRefine", 0, "e3d0ff55-f671-4626-b424-3007aebdebd3"),
                                 ("CRefine", 0, self.identifiers[2])):
            with db:
                db.execute("UPDATE isabelle_session_info SET session_name=?, return_code=?, uuid=?", (name, code, uuid))
            with self.subTest(name=name, code=code, uuid=uuid), self.assertRaises(ValueError):
                self.check()

    def test_reject_reused_group(self):
        db = sqlite3.connect(self.logs / "KuzelanProbe.db")
        with db:
            db.execute("UPDATE isabelle_session_info SET uuid=?", (self.identifiers[2],))
        db.close()
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_missing_session(self):
        with self.assertRaises(ValueError):
            self.check(extra=(("CRefine",),))


if __name__ == "__main__":
    unittest.main()
