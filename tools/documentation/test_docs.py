"""Exercise the documentation CLI against disposable files and local commits."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


def page(title, kind, body):
    return f"""---
title: {title}
type: {kind}
status: active
tags:
  - security
milestones:
  - M1
---
# {title}

{body}
"""


class DocsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "repo"
        (self.root / "tools/documentation").mkdir(parents=True)
        shutil.copy(Path(__file__).with_name("check_docs.py"), self.root / "tools/documentation")
        self.docs = self.root / "docs"
        (self.docs / "milestones").mkdir(parents=True)
        self.index = self.docs / "README.md"
        self.status = self.docs / "STATUS.md"
        self.spec = self.docs / "milestones/M1.md"
        links = "[Status](STATUS.md) [Read](milestones/M1.md#read-policy)"
        self.index.write_text(page("Guide", "guide", links))
        self.status.write_text(page("Status", "status", "Ready for tests."))
        self.spec.write_text(page("Milestone", "milestone", "## Read policy\n\nCheck the grant."))

    def command(self, *args, check=True):
        # Never inherit a caller's Git directory, index, hooks or signing settings.
        env = {"PATH": os.environ["PATH"], "HOME": str(self.root), "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(args, cwd=self.root, env=env, text=True, capture_output=True,
                              timeout=10, check=check)

    def expect(self, success, base=None):
        args = ["--base", base] if base else []
        result = self.command(sys.executable, "-B", "tools/documentation/check_docs.py", *args, check=False)
        output = result.stdout + result.stderr
        self.assertNotIn("Traceback", output)
        if success:
            self.assertEqual(result.returncode, 0, output)
        else:
            self.assertGreater(result.returncode, 0, output)
            self.assertTrue(output.strip(), "Expected a diagnostic")

    def test_static_without_git(self):
        (self.docs / "More notes.md").write_text(page("Notes", "guide", "[Back](README.md)"))
        self.index.write_text(self.index.read_text() + """
[Notes](More%20notes.md)
`[[example]] [example](missing.md)`

```md
[[example]] [example](missing.md)
```
""")
        self.expect(True)

    def test_metadata(self):
        original = self.status.read_text()
        for old, new in [
            ("security", "unknown-tag"),
            ("status: active", "status: active\nstatus: active"),
            ("M1", "M99"),
            ("milestones:\n  - M1", "milestones:"),
            ("type: status", "type: invalid"),
            ("status: active", "status: invalid"),
            ("# Status", "# Different"),
        ]:
            with self.subTest(new=new):
                self.status.write_text(original.replace(old, new))
                self.expect(False)

    def test_bad_links(self):
        (self.root.parent / "outside.md").write_text("# Outside\n")
        original = self.index.read_text()
        for link in ["[Unclosed](STATUS.md", "[[Status]]", "[Missing](missing.md)", "[Case](status.md)",
                     "[Escape](../../outside.md)", "[Bad](STATUS.md#missing)"]:
            with self.subTest(link=link):
                self.index.write_text(original + "\n" + link + "\n")
                self.expect(False)

    def test_security_property_needs_both_links(self):
        note = self.docs / "claim.md"
        (self.docs / "proof.md").write_text(page("Proof", "verification", "Results"))
        (self.docs / "threat.md").write_text(page("Threat", "threat-model", "Assumptions"))
        links = "[Proof](proof.md) [Threat](threat.md)"
        self.index.write_text(self.index.read_text() + "[Claim](claim.md) " + links)
        note.write_text(page("Claim", "security-property", links))
        self.expect(True)
        for missing in links.split():
            note.write_text(page("Claim", "security-property", links.replace(missing, "")))
            self.expect(False)

    def test_roadmap_and_milestone_identity(self):
        self.index.write_text(self.index.read_text() + "[Map](ROADMAP.md)")
        roadmap = self.docs / "ROADMAP.md"
        roadmap.write_text(page("Map", "roadmap", "See the index."))
        self.expect(False)
        roadmap.write_text(page("Map", "roadmap", "[Read](milestones/M1.md)"))
        self.expect(True)
        self.spec.write_text(self.spec.read_text().replace("milestones:\n  - M1", "milestones: []"))
        self.expect(False)

    def test_foundation_milestone(self):
        note = self.docs / "milestones/K0.md"
        note.write_text(page("Foundation", "milestone", "Check provenance.").replace("  - M1", "  - K0"))
        self.index.write_text(self.index.read_text() + "[Foundation](milestones/K0.md)")
        self.expect(True)
        note.write_text(note.read_text().replace("  - K0", "  - M1"))
        self.expect(False)

    def test_decimal_milestone(self):
        note = self.docs / "milestones/M2.5.md"
        original = page("Review", "milestone", "Check the assumptions.")
        note.write_text(original.replace("  - M1", "  - M2.5"))
        link = "[Review](milestones/M2.5.md)"
        self.index.write_text(self.index.read_text() + f"[Map](ROADMAP.md) {link}")
        roadmap = self.docs / "ROADMAP.md"
        listing = page("Map", "roadmap", "[Read](milestones/M1.md)")
        roadmap.write_text(listing)
        self.expect(False)  # Reachable from the index, missing from the roadmap.
        roadmap.write_text(listing + link)
        self.expect(True)
        status = self.status.read_text().replace("milestones:\n  - M1", "milestones: [M1, M2.5]")
        self.status.write_text(status)
        self.expect(True)
        for unknown in ["M2x5", "M2.5.1", "M2.50", "M2.6"]:
            with self.subTest(reference=unknown):
                self.status.write_text(status.replace("M2.5", unknown))
                self.expect(False)
        self.status.write_text(status)
        note.write_text(original)  # M1 exists, but the note must name itself.
        self.expect(False)

    def test_invalid_decimal_milestone_filenames(self):
        original = self.index.read_text()
        for name in ["K00", "K0.5", "M0.5", "M02.5", "M2.0", "M2.05", "M2x5", "M2.5.1"]:
            with self.subTest(name=name):
                note = self.docs / "milestones" / f"{name}.md"
                note.write_text(page("Review", "milestone", "Check.").replace("  - M1", f"  - {name}"))
                self.index.write_text(original + f"[Review](milestones/{name}.md)")
                self.expect(False)
                note.unlink()

    def test_only_visible_links_connect_notes(self):
        original = self.index.read_text()
        link = "[Read](milestones/M1.md#read-policy)"
        for hidden in [link[1:], "!" + link, "<!-- " + link + " -->",
                       "<!--\n" + link + "\n-->", "\n    " + link]:
            with self.subTest(hidden=hidden):
                self.index.write_text(original.replace(link, hidden))
                self.expect(False)
        self.index.write_text(original + "\n<!-- [Old](missing.md) -->\n")
        self.expect(True)

    def test_disconnected_cycle(self):
        (self.docs / "A.md").write_text(page("First", "guide", "[Next](B.md)"))
        (self.docs / "B.md").write_text(page("Second", "guide", "[Back](A.md)"))
        self.expect(False)
        self.index.write_text(self.index.read_text() + "\n[Start](A.md)\n")
        self.expect(True)

    def commit(self, message):
        self.command("git", "add", "-A")
        self.command("git", "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                     "commit", "-qm", message)

    def baseline(self):
        source = self.root / "src/lib.rs"
        source.parent.mkdir()
        source.write_text("fn read() {}\n")
        self.command("git", "init", "-q")
        self.commit("Baseline")
        self.expect(True, "HEAD")
        return source

    def test_base_must_exist(self):
        self.baseline()
        self.expect(False, "unknown-revision")

    def test_compares_committed_changes_to_requested_base(self):
        source = self.baseline()
        self.spec.write_text(self.spec.read_text() + "\nDescribe the key.\n")
        self.expect(True, "HEAD")
        source.write_text("fn read(key: u8) {}\n")
        self.commit("Change read without status")
        self.expect(False, "HEAD~1")
        self.status.write_text(self.status.read_text() + "\nKey added.\n")
        self.expect(True, "HEAD~1")

    def test_code_changes(self):
        source = self.baseline()
        added = source.with_name("new.rs")
        added.write_text("fn new() {}\n")
        self.expect(False, "HEAD")
        added.unlink()
        source.rename(added)
        self.command("git", "add", "-A")
        self.expect(False, "HEAD")
        added.unlink()
        self.command("git", "add", "-A")
        self.expect(False, "HEAD")

    def test_requires_both_bodies(self):
        source = self.baseline()
        source.write_text("fn read(key: u8) {}\n")
        status, spec = self.status.read_text(), self.spec.read_text()
        self.spec.write_text(spec + "\nCheck the key.\n")
        self.expect(False, "HEAD")
        self.status.write_text(status.replace("Status", "Progress"))
        self.expect(False, "HEAD")
        self.status.write_text(status + "\nKey checks added.\n")
        self.expect(True, "HEAD")
        for edit in [spec, spec + "\n<!-- Later -->", spec.replace("active", "proposed"), spec.replace("Check ", "Check  ")]:
            with self.subTest(edit=edit):
                self.spec.write_text(edit)
                self.expect(True)
                self.expect(False, "HEAD")

    def test_template_and_removed_page_do_not_count(self):
        (self.docs / "templates").mkdir()
        template = self.docs / "templates/example.md"
        template.write_text(page("Example", "template", "Describe the change."))
        old = self.docs / "Old.md"
        old.write_text(page("Old", "guide", "Old policy."))
        links = "[Example](templates/example.md) [Old](Old.md)"
        self.status.write_text(self.status.read_text() + links + "\n")
        source = self.baseline()
        source.write_text("fn new_read() {}\n")
        self.status.write_text(self.status.read_text() + "\nChanged the read.\n")
        template.write_text(template.read_text() + "\nAdd evidence.\n")
        self.expect(False, "HEAD")
        old.write_text(page("Old", "template", "Describe a future policy."))
        self.expect(False, "HEAD")
        old.unlink()
        self.status.write_text(self.status.read_text().replace(" [Old](Old.md)", ""))
        self.expect(True)
        self.expect(False, "HEAD")


if __name__ == "__main__":
    unittest.main()
