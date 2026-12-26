"""Saved-report dashboard tests; fixtures never execute repository code."""
import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from aeppo.cli import main


class DashboardTests(unittest.TestCase):
    def finding(self, **changes):
        item = dict(path="src/main.py", line=7, rule_id="PY001", severity="medium",
                    message="Review this call", category="command-execution", confidence="high",
                    recommendation="Check the input")
        item.update(changes)
        return item

    def render(self, payload):
        from aeppo.dashboard import render
        return render(payload, "report.json")

    def test_populated_report_embeds_findings_as_inert_json_with_hashed_assets(self):
        import base64
        import hashlib
        import re
        from html import unescape
        attack = '</script><img src="https://example.invalid/x" onerror="alert(1)">'
        html = self.render([self.finding(message=attack)])
        self.assertNotIn(attack, html)
        data = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', html, re.S).group(1)
        self.assertEqual(json.loads(data)["findings"][0]["message"], attack)
        policy = unescape(re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1))
        self.assertIn("default-src 'none'", policy)
        self.assertIn("connect-src 'none'", policy)
        for tag in ("style", "script"):
            content = re.search(r'<' + tag + r'>(.*?)</' + tag + '>', html, re.S).group(1)
            digest = base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()
            self.assertIn("'sha256-" + digest + "'", policy)
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("localStorage", html)
        for control in ('id="search"', 'id="severity"', 'id="rule"', 'id="detail"'):
            self.assertIn(control, html)

    def test_validation_accepts_scan_and_check_reports_and_drops_unknown_fields(self):
        from aeppo.dashboard import validate
        finding = self.finding(extra="unused")
        self.assertNotIn("extra", validate([finding])["findings"][0])
        check = dict(source="demo", commit=None, verdict="review", reasons=[], findings=[self.finding(section="Installing")])
        self.assertEqual(validate(check)["findings"][0]["section"], "Installing")
        self.assertEqual(validate(check)["verdict"], "review")
        self.assertEqual(validate([]), {"kind": "scan", "findings": []})

    def test_validation_rejects_invalid_shapes_and_types(self):
        from aeppo.dashboard import validate
        cases = [None, {}, {"findings": []}, "[]", [None], [self.finding(line=True)],
                 [self.finding(line=0)], [self.finding(line=1.5)], [self.finding(severity="urgent")],
                 [self.finding(path=3)], [self.finding(message=None)], [self.finding(confidence="urgent")],
                 [self.finding(message="x" * 65537)], [self.finding(line=2**53)],
                 [dict(path="x", line=1)], [self.finding(section=[])]]
        for payload in cases:
            with self.subTest(payload_type=type(payload).__name__):
                with self.assertRaises(ValueError):
                    validate(payload)

    def test_cli_rejects_invalid_input_without_touching_output(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            output = Path(directory) / "dashboard.html"
            output.write_text("keep this")
            for text in ('{broken', '{}', '[null]', '[{"message":"private-marker"}]', '[NaN]', '\ufeff[]'):
                source.write_text(text, encoding="utf-8")
                with redirect_stderr(StringIO()) as error:
                    result = main(["dashboard", str(source), "--output", str(output)])
                self.assertEqual(result, 2)
                self.assertIn("aeppo:", error.getvalue())
                self.assertNotIn("private-marker", error.getvalue())
                self.assertEqual(output.read_text(), "keep this")

    def test_cli_handles_missing_directory_and_oversized_input(self):
        from aeppo.dashboard import MAX_REPORT_BYTES
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "report.json"
            output = root / "dashboard.html"
            for target in (source, root):
                with redirect_stderr(StringIO()):
                    self.assertEqual(main(["dashboard", str(target), "--output", str(output)]), 2)
            source.write_bytes(b" " * (MAX_REPORT_BYTES + 1))
            with redirect_stderr(StringIO()):
                self.assertEqual(main(["dashboard", str(source), "--output", str(output)]), 2)
            self.assertFalse(output.exists())
            source.write_text("[]")
            with redirect_stderr(StringIO()):
                self.assertEqual(main(["dashboard", str(source), "--output", str(root / "missing" / "out.html")]), 2)

    def test_cli_never_overwrites_input_or_alias(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            alias = Path(directory) / "alias.json"
            hardlink = Path(directory) / "hardlink.json"
            source.write_text("[]")
            alias.symlink_to(source)
            os.link(source, hardlink)
            for output in (source, alias, hardlink):
                with redirect_stderr(StringIO()):
                    self.assertEqual(main(["dashboard", str(source), "--output", str(output)]), 2)
                self.assertEqual(source.read_text(), "[]")

    def test_output_is_private_and_source_paths_are_never_opened(self):
        from unittest.mock import patch
        with TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            output = Path(directory) / "dashboard.html"
            source.write_text(json.dumps([self.finding(path="/does/not/exist.py")]))
            with patch("aeppo.cli.scan_path", side_effect=AssertionError("Must not scan")):
                with redirect_stderr(StringIO()):
                    self.assertEqual(main(["dashboard", str(source), "--output", str(output)]), 0)
            self.assertIn("/does/not/exist.py", output.read_text())
            if os.name != "nt":
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_default_output_real_cli_success_even_with_findings(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            source.write_text(json.dumps([self.finding()]))
            root = str(Path(__file__).resolve().parents[1])
            env = dict(os.environ, PYTHONPATH=root)
            process = subprocess.run([sys.executable, "-m", "aeppo", "dashboard", str(source)], cwd=directory, env=env, capture_output=True, text=True)
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertTrue((Path(directory) / "aeppo-dashboard.html").exists())

    def test_symlink_loops_report_a_cli_error_instead_of_a_traceback(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "loop.json"
            source.symlink_to(source.name)
            with redirect_stderr(StringIO()) as error:
                self.assertEqual(main(["dashboard", str(source), "--output", str(Path(directory) / "out.html")]), 2)
            self.assertIn("aeppo:", error.getvalue())

    def test_check_report_shows_its_verdict_and_sections(self):
        import re
        from aeppo.dashboard import render, validate
        check = dict(source="owner/repo", commit="abc", verdict="danger", reasons=[],
                     findings=[self.finding(section="tests", severity="high"), self.finding(section="agent", rule_id="AGT002")])
        html = render(validate(check), "check.json")
        self.assertIn('class="verdict danger"', html)
        self.assertIn("DANGER", html)
        self.assertIn("owner/repo", html)
        self.assertIn("affected files", html)
        home = str(Path.home())
        demo = os.path.join("code", "demo")  # the system's separator, as aeppo check gives it
        self.assertIn("~" + os.sep + demo, render(validate(dict(check, source=os.path.join(home, demo))), "check.json"))
        self.assertIn('id="section"', html)
        data = json.loads(re.search(r'<script id="report-data" type="application/json">(.*?)</script>', html, re.S).group(1))
        keys = [key for key, _label in data["sections"]]
        self.assertLess(keys.index("agent"), keys.index("tests"))  # what runs on its own is listed before the tests
        with self.assertRaises(ValueError):
            validate(dict(check, verdict="maybe"))

    def test_inventory_report(self):
        from aeppo.dashboard import render, validate
        attack = '<img src=x onerror="alert(1)">'
        inventory = {"verdict": "review", "checked_online": False,
                     "sources": [{"kind": "npm", "label": attack, "location": "~/.nvm", "installed": [{"name": "eslint", "version": "10.3.0", "packages": 3}]}],
                     "findings": [{"rule_id": "CRED002", "severity": "medium", "where": "~/.ssh/id_ed25519", "message": "SSH key has no passphrase.", "recommendation": "Add one."}]}
        report = validate(inventory)
        self.assertEqual(report["findings"][0]["path"], "~/.ssh/id_ed25519")
        self.assertIsNone(report["findings"][0]["line"])
        self.assertEqual(report["findings"][0]["category"], "secrets")
        html = render(report, "inventory.json")
        self.assertNotIn(attack, html)
        self.assertIn("&lt;img src=x", html)
        self.assertIn("eslint 10.3.0", html)
        self.assertIn('class="verdict review"', html)
        self.assertNotIn('id="section"', html)
        self.assertIn("affected locations", html)

    def test_inventory_summary_counts_findings_per_place(self):
        import re
        from aeppo.dashboard import render, validate
        attack = 'project <b onclick="x">evil</b>'
        def item(where, severity, rule="VULN001"):
            return {"rule_id": rule, "severity": severity, "where": where, "message": "m", "recommendation": "r"}
        inventory = {"verdict": "review", "checked_online": True, "sources": [],
                     "findings": [item("npm global eslint", "medium")] * 3 + [item(attack, "high"), item(attack, "low", "MAL001"), item("credentials SSH key", "medium", "CRED002")]}
        html = render(validate(inventory), "inventory.json")
        self.assertNotIn(attack, html)
        self.assertIn("Where the findings are", html)
        self.assertIn('id="place"', html)
        rows = re.findall(r'<tr><td><button type="button" class="place" data-place="([^"]*)">', html)
        # Most severe first: the place with a high finding, then the most medium findings.
        self.assertEqual(rows, ['project &lt;b onclick=&quot;x&quot;&gt;evil&lt;/b&gt;', "npm global eslint", "credentials SSH key"])
        self.assertIn('<td class="num high">1</td><td class="num medium"></td><td class="num low">1</td><td class="num">2</td><td class="mono rules">MAL001 (1), VULN001 (1)</td>', html)
        data = json.loads(re.search(r'<script id="report-data" type="application/json">(.*?)</script>', html, re.S).group(1))
        self.assertEqual(data["places"][0], attack)
        self.assertEqual({finding["place"] for finding in data["findings"]}, set(data["places"]))

    def test_scan_summary_groups_by_first_folder_only_when_there_are_several(self):
        import re
        from aeppo.dashboard import render, validate
        one = render(validate([self.finding(path="src/a.py"), self.finding(path="src/b.py")]), "scan.json")
        self.assertNotIn("Where the findings are", one)
        self.assertNotIn('id="place"', one)
        html = render(validate([self.finding(path="repo-a/src/a.py", severity="high"), self.finding(path="./repo-b/x.py"),
                                self.finding(path=".github/workflows/ci.yml"), self.finding(path="setup.py")]), "scan.json")
        rows = re.findall(r'data-place="([^"]*)"', html)
        self.assertEqual(rows, ["repo-a", "(top level)", ".github", "repo-b"])  # equal counts: by name
        self.assertIn("Repository or folder", html)

    def test_check_report_has_no_place_summary(self):
        from aeppo.dashboard import render, validate
        check = dict(source="demo", commit=None, verdict="review", reasons=[], findings=[self.finding(path="a/x.py"), self.finding(path="b/y.py")])
        self.assertNotIn("Where the findings are", render(validate(check), "check.json"))

    def test_watch_state_with_history(self):
        with TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            state.mkdir()
            (state / "last.json").write_text(json.dumps({"time": "2026-12-10T01:00:00+00:00", "verdict": "review",
                "findings": {"k": {"rule_id": "VULN001", "severity": "high", "where": "pnpm global vercel", "message": "undici has an advisory.", "recommendation": "Upgrade."}},
                "startup": {"LaunchAgents com.example.app": "/Applications/Example.app <b>x</b>"}}))
            (state / "history.jsonl").write_text("\n".join([
                json.dumps({"time": "2026-12-09T01:00:00+00:00", "verdict": "clear", "total": 0, "new": 0, "fixed": 0, "new_startup": 0, "first": True}),
                "not json",
                json.dumps({"time": "2026-12-10T01:00:00+00:00", "verdict": "review", "total": 1, "new": 1, "fixed": 0, "new_startup": 1, "first": False}),
            ]))
            output = Path(directory) / "watch.html"
            previous = os.environ.get("AEPPO_STATE_DIR")
            os.environ["AEPPO_STATE_DIR"] = str(state)
            try:
                with redirect_stderr(StringIO()):
                    self.assertEqual(main(["dashboard", "--watch", "--output", str(output)]), 0)
            finally:
                if previous is None:
                    del os.environ["AEPPO_STATE_DIR"]
                else:
                    os.environ["AEPPO_STATE_DIR"] = previous
            html = output.read_text()
        self.assertIn("Checks, newest first", html)
        self.assertLess(html.index("2026-12-10T01:00:00"), html.index("2026-12-09T01:00:00"))
        self.assertIn("first check", html)
        self.assertIn("Startup items being watched (1)", html)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", html)
        self.assertIn("pnpm global vercel", html)

    def test_missing_input_or_watch_state(self):
        with TemporaryDirectory() as directory:
            previous = os.environ.get("AEPPO_STATE_DIR")
            os.environ["AEPPO_STATE_DIR"] = str(Path(directory) / "empty")
            try:
                with redirect_stderr(StringIO()) as error:
                    self.assertEqual(main(["dashboard", "--watch", "--output", str(Path(directory) / "o.html")]), 2)
                self.assertIn("aeppo watch run", error.getvalue())
                with redirect_stderr(StringIO()):
                    self.assertEqual(main(["dashboard", "--output", str(Path(directory) / "o.html")]), 2)
            finally:
                if previous is None:
                    del os.environ["AEPPO_STATE_DIR"]
                else:
                    os.environ["AEPPO_STATE_DIR"] = previous

    def test_empty_report_cli_writes_offline_dashboard(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            output = Path(directory) / "dashboard.html"
            source.write_text("[]", encoding="utf-8")
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                result = main(["dashboard", str(source), "--output", str(output)])
            self.assertEqual(result, 0)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("wrote", stderr.getvalue())
            html = output.read_text(encoding="utf-8")
            self.assertIn("aeppo dashboard", html)
            self.assertIn("No findings in this saved report", html)
            self.assertIn("sensitive", html)
            self.assertIn("not a guarantee", html)
            self.assertEqual(source.read_text(), "[]")


if __name__ == "__main__":
    unittest.main()
