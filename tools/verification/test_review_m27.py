"""Offline checks for the replay reader using synthetic records."""

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import review_m27


class ProofOptions(unittest.TestCase):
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
    groups = (("KuzelanProbe",), ("Word_Lib", "UmmTypes"), ("CBaseRefine", "InfoFlowC"))
    identifiers = tuple(f"00000000-0000-4000-8000-{i:012d}" for i in range(3))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name).resolve()
        self.logs = self.out / "home/.isabelle/Isabelle2025-2/heaps/polyml-5.9.2_x86_64_32-linux/log"
        self.logs.mkdir(parents=True)
        for group, identifier in zip(self.groups, self.identifiers):
            for name in group:
                db = sqlite3.connect(self.logs / f"{name}.db")
                with db:
                    db.execute("CREATE TABLE isabelle_session_info(session_name TEXT, return_code INTEGER, uuid TEXT)")
                    db.execute("INSERT INTO isabelle_session_info VALUES (?,?,?)", (name, 0, identifier))
                db.close()

    def check(self, host=("Linux", "x86_64"), extra=()):
        review_m27.check_databases(self.out, self.groups + extra, host)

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
        self.check()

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
