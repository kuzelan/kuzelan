"""Exercise the public command without installing tools or running guests."""

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMMAND = ROOT / "kuzelan"


class CommandTests(unittest.TestCase):
    def test_help(self):
        with tempfile.TemporaryDirectory() as tmp:
            def help_for(*args):
                return subprocess.run([COMMAND, *args, "--help"], cwd=tmp, check=True,
                                      capture_output=True, text=True, timeout=10).stdout

            overview = help_for()
            for name in ("m1", "m2", "m2.5", "m2.6", "m2.7", "e1", "m3", "m4.0", "m4.1", "m4.2", "m4.4", "m5.0", "m5.1", "m5.1-values", "m5.2", "m5.3", "m5.4", "m5.5", "m6"):
                with self.subTest(name=name):
                    self.assertIn(name, overview)
                    self.assertIn(f"./kuzelan {name} ", help_for(name))
            self.assertIn("./kuzelan m2.7 aws ", help_for("m2.7", "aws"))
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_rejected_arguments(self):
        for args in (("m26", "all"), ("../m1", "check"), ("unknown", "--help"),
                     ("m4.0", "unknown"), ("m4.1", "unknown"), ("m4.2", "unknown"), ("m4.4", "unknown"), ("m5.0", "unknown"), ("m5.1", "unknown"), ("m5.1-values", "unknown"), ("m5.2", "unknown"), ("m5.3", "unknown"), ("m5.4", "unknown"), ("m5.5", "unknown"), ("m6", "unknown"), ("m3", "unknown"), ("m2.7", "unknown")):
            with self.subTest(args=args):
                result = subprocess.run([COMMAND, *args], capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()
