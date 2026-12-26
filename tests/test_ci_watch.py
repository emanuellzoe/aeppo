"""Regression tests for the real watch smoke job's exit-code guard."""
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path


@unittest.skipUnless(shutil.which("bash"), "the watch smoke job uses Bash")
class WatchWorkflowTests(unittest.TestCase):
    def test_smoke_guard_accepts_only_documented_result_codes(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
        match = re.search(r"^\s*(check\(\) \{[^\n]+\})\s*$", workflow, re.MULTILINE)
        assert match is not None, "watch smoke exit-code guard must be present"
        helper = match.group(1)
        bash = shutil.which("bash")
        assert bash is not None
        for code in (0, 1, 2, 3, 4, 127, 130):
            with self.subTest(code=code):
                # Run the actual workflow helper, not a copy of its implementation.
                script = helper + "\ncheck bash -c 'exit {}'\nprintf accepted".format(code)
                result = subprocess.run([bash, "-e", "-o", "pipefail", "-c", script], capture_output=True, text=True, timeout=10)
                if code in (0, 1, 3):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, "accepted")
                else:
                    self.assertNotEqual(result.returncode, 0, "unexpected status {} was silently accepted".format(code))
                    self.assertNotIn("accepted", result.stdout)


class WindowsSchedulerCoverageTests(unittest.TestCase):
    def test_windows_scheduler_test_runs_without_posix_uid(self):
        script = """
import os
import sys
import unittest
sys.path.insert(0, sys.argv[1])
if hasattr(os, 'getuid'):
    del os.getuid
suite = unittest.defaultTestLoader.loadTestsFromName('test_watch.InstallTests.test_windows_task_scheduler')
result = unittest.TextTestRunner().run(suite)
sys.exit(0 if result.wasSuccessful() and result.testsRun == 1 and not result.skipped else 1)
"""
        result = subprocess.run([sys.executable, "-c", script, str(Path(__file__).resolve().parent)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
