"""Local M2.5 counterexamples. Neither a proof checker nor a deployment verifier."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BOOT = Path("experiments/m2-microkit-boot")
SYSTEM = str(BOOT / "system.xml")
HEADER = re.compile(r"microkit-sdk-2\.4\.0/board/([^/]+)/(debug|release)/include/kernel/gen_config.h")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compare_image(reference, candidate):
    """Compare the runner's measurements under the trusted local build assumption."""
    for record in (reference, candidate):
        value = record.get("loader.img")
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
            raise ValueError("missing or malformed image digest")
    if reference["loader.img"] != candidate["loader.img"]:
        raise ValueError("different image")


def compare_traces(original, priority, restored):
    for label, trace in (("priority-1", priority), ("restored", restored)):
        if trace != original:
            raise ValueError(f"{label} serial trace differs from original")


class ArchitectureReview(unittest.TestCase):
    def test_diagnostic_drift_with_same_ready_marker(self):
        original = b"diagnostic 0\nKUZELAN:M2:RUST:READY\n"
        compare_traces(original, original, original)
        for changed in (original.replace(b"0", b"1"), original.replace(b"\n", b"\r\n", 1)):
            with self.assertRaisesRegex(ValueError, "priority-1 serial trace"):
                compare_traces(original, changed, original)
            with self.assertRaisesRegex(ValueError, "restored serial trace"):
                compare_traces(original, original, changed)

    def check_profiles(self, manifest):
        archive = ROOT / ".tools/m2/sdk.tar.gz"
        self.assertEqual(digest(archive.read_bytes()), manifest["sdk_sha256"])
        profiles = {}
        with tarfile.open(archive, "r|gz") as sdk:
            for item in sdk:
                match = HEADER.fullmatch(item.name)
                if match:
                    data = sdk.extractfile(item).read()
                    flags = set(re.findall(r"^#define CONFIG_(\w+) +1$", data.decode(), re.M))
                    profiles[match.groups()] = flags
                    if match[1] == manifest["board"]:
                        print(match[2], "gen_config.h", digest(data))
                        if match[2] == "debug":
                            self.assertEqual(digest(data), manifest["sdk_files"]["include/kernel/gen_config.h"])
        debug = profiles[manifest["board"], "debug"]
        self.assertTrue({"KERNEL_MCS", "FASTPATH", "PRINTING", "DEBUG_BUILD"} <= debug)
        self.assertNotIn("VERIFICATION_BUILD", debug)
        counts = Counter()
        for (board, mode), flags in profiles.items():
            if mode == "release":
                self.assertTrue({"KERNEL_MCS", "FASTPATH", "HAVE_FPU", "VERIFICATION_BUILD"} <= flags, board)
                self.assertFalse({"PRINTING", "DEBUG_BUILD", "BINARY_VERIFICATION_BUILD"} & flags, board)
                arches = flags & {"ARCH_AARCH64", "ARCH_RISCV64", "ARCH_X86_64"}
                self.assertEqual(len(arches), 1)
                counts.update(arches)
        print("Microkit 2.4.0 release profiles with MCS and fastpath", dict(counts))
        self.assertEqual(counts, {"ARCH_AARCH64": 21, "ARCH_RISCV64": 6, "ARCH_X86_64": 2})
        self.assertIn((manifest["board"], "release"), profiles)

    def boot(self, xml, label):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            shutil.copyfile(ROOT / "m2", work / "m2")
            shutil.copytree(ROOT / BOOT, work / BOOT)
            (work / SYSTEM).write_bytes(xml)
            (work / ".tools").symlink_to(ROOT / ".tools", target_is_directory=True)
            dest = self.evidence / label
            with (self.evidence / (label + ".log")).open("w") as log:
                subprocess.run([sys.executable, "-B", "m2", "demo"], cwd=work,
                               check=True, timeout=90, stdout=log, stderr=subprocess.STDOUT)
            run, = (work / ".evidence/m2").glob("demo-*")
            shutil.copytree(run, dest)
        manifest = json.loads((dest / "manifest.json").read_text())
        positive = dest / "positive"
        result = json.loads((positive / "result.json").read_text())
        self.assertEqual((result["checker_exit"], result["result"]), (0, "ready"))
        trace = (positive / "serial.log").read_bytes()
        self.assertEqual(trace.splitlines()[-1], b"KUZELAN:M2:RUST:READY")
        self.assertEqual(result["sha256"]["system.xml"], digest(xml))
        self.assertEqual(manifest["sources"][SYSTEM], digest(xml))
        print(label, "ready", result["sha256"]["loader.img"], "serial", digest(trace))
        return (manifest, result["qemu"], result["sha256"]), trace

    def test_same_marker_different_image(self):
        parent = ROOT / ".evidence"
        parent.mkdir(exist_ok=True)
        self.evidence = Path(tempfile.mkdtemp(prefix="m25-", dir=parent))
        print("Evidence:", self.evidence.relative_to(ROOT), flush=True)
        original = (ROOT / SYSTEM).read_bytes()
        token = b'<protection_domain name="kuzelan_boot">'
        self.assertEqual(original.count(token), 1)
        changed = original.replace(token, token[:-1] + b' priority="1">')
        first, original_trace = self.boot(original, "original")
        self.check_profiles(first[0])
        other, priority_trace = self.boot(changed, "priority-1")
        # Hold the task, tools, kernel and invocation constant. Only XML and image may differ.
        manifest, command, hashes = first
        new_manifest, new_command, new_hashes = other
        expected_sources = manifest["sources"] | {SYSTEM: digest(changed)}
        self.assertEqual(manifest | {"sources": expected_sources}, new_manifest)
        self.assertEqual(command, new_command)
        self.assertEqual(hashes.keys(), {"task.rs", "task.elf", "system.xml", "loader.img"})
        self.assertEqual(hashes.keys(), new_hashes.keys())
        differences = {k for k in hashes if hashes[k] != new_hashes[k]}
        self.assertEqual(differences, {"system.xml", "loader.img"})
        with self.assertRaisesRegex(ValueError, "different image"):
            compare_image(hashes, new_hashes)
        for invalid in ({}, {"loader.img": None}, {"loader.img": "incomplete"}):
            with self.assertRaisesRegex(ValueError, "missing or malformed"):
                compare_image(hashes, invalid)
        print("Rejected changed image and missing or malformed measurements")
        restored, restored_trace = self.boot(original, "restored")
        compare_image(hashes, restored[2])
        self.assertEqual(first, restored)
        compare_traces(original_trace, priority_trace, restored_trace)
        print("All three serial traces match byte for byte")
        self.assertEqual((ROOT / SYSTEM).read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
