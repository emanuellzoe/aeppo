"""The accuracy benchmark's comparison and report logic (offline; no repository is fetched)."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("accuracy", str(ROOT / "scripts" / "accuracy.py"))
accuracy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(accuracy)

COMMIT = "a" * 40


def result(verdict="clear", counts=None, commit=COMMIT):
    return {"commit": commit, "kind": "python", "files": 100, "verdict": verdict, "counts": counts or {}, "danger": [], "seconds": 0}


class CompareTests(unittest.TestCase):
    def test_same_results_are_neither_better_nor_worse(self):
        baseline = {"o/r": result(counts={"PY001:medium": 2})}
        self.assertEqual(accuracy.compare({"o/r": result(counts={"PY001:medium": 2})}, baseline), ([], []))

    def test_worse_verdict_and_new_findings_are_regressions(self):
        baseline = {"o/r": result(counts={"PY001:medium": 1})}
        regressions, improvements = accuracy.compare({"o/r": result("danger", {"PY001:medium": 1, "SH001:high": 1})}, baseline)
        self.assertEqual(regressions, ["o/r: verdict clear -> danger", "o/r: SH001:high 0 -> 1"])
        self.assertEqual(improvements, [])

    def test_fewer_findings_are_improvements(self):
        baseline = {"o/r": result("review", {"PY002:high": 2})}
        regressions, improvements = accuracy.compare({"o/r": result("clear", {"PY002:high": 1})}, baseline)
        self.assertEqual(regressions, [])
        self.assertEqual(improvements, ["o/r: verdict review -> clear", "o/r: PY002:high 2 -> 1"])

    def test_missing_or_stale_baseline_entries_fail(self):
        regressions, _ = accuracy.compare({"o/r": result()}, {})
        self.assertIn("not in the baseline", regressions[0])
        regressions, _ = accuracy.compare({"o/r": result()}, {"o/r": result(commit="b" * 40)})
        self.assertIn("baseline is for commit bbbbbbbbbbbb", regressions[0])


class ReportTests(unittest.TestCase):
    def test_markdown_lists_danger_reasons(self):
        danger = result("danger", {"SH001:high": 1})
        danger["danger"] = ["Makefile:5 SH001"]
        text = accuracy.markdown({"o/r": danger, "o/s": result()}, None)
        self.assertIn("**1 DANGER**, 0 REVIEW, 1 no known issues", text)
        self.assertIn("| o/r | python | 100 | DANGER | 1 | 0 | 0 | SH001 (1) |", text)
        self.assertIn("- o/r: `Makefile:5 SH001`", text)


class ManifestTests(unittest.TestCase):
    def test_every_pinned_repository_has_a_baseline_for_its_commit(self):
        repos = json.loads(accuracy.REPOS.read_text(encoding="utf-8"))["repos"]
        baseline = json.loads(accuracy.BASELINE.read_text(encoding="utf-8"))
        for entry in repos:
            with self.subTest(repo=entry["repo"]):
                self.assertRegex(entry["commit"], r"^[0-9a-f]{40}$")
                self.assertEqual(baseline[entry["repo"]]["commit"], entry["commit"])


if __name__ == "__main__":
    unittest.main()
