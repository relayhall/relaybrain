import subprocess
import sys
import unittest


class BootstrapBoundary(unittest.TestCase):
    def test_no_runtime_fails_closed(self):
        proc = subprocess.run([sys.executable, "-m", "relaybrain"], stdin=subprocess.DEVNULL, timeout=300, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("No runtime is implemented", proc.stderr)

    def test_version_is_offline(self):
        proc = subprocess.run([sys.executable, "-m", "relaybrain", "--version"], stdin=subprocess.DEVNULL, timeout=300, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "0.1.0b1")
