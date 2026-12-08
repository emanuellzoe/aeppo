"""aeppo watch: state, diffs, notifications and the LaunchAgent, all in temporary folders.

launchctl and osascript are replaced by fakes; nothing is scheduled or shown on this machine.
"""
import contextlib
import io
import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path

from aeppo import osv, watch

from test_inventory import FakeHome
from test_osv import FakeOSV, record


def fake_osv(vulnerable):
    vulns = {key: ["GHSA-{}-bbbb-cccc".format(name[:4].ljust(4, "x"))] for key in vulnerable for name in [key[1]]}
    records = {ids[0]: record(ids[0], key[1], key[0], database_specific={"severity": "HIGH"}) for key, ids in vulns.items()}
    return osv.Client(fetch=FakeOSV(vulns, records))


class WatchRunTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeHome()
        self.state = self.fake.home / "state"
        self.notes = []

    def tearDown(self):
        self.fake.close()

    def check(self, vulnerable, notify=True):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = watch.run(notify=notify, state=self.state, home=self.fake.home, env={}, system_paths=False, client=fake_osv(vulnerable),
                             fetch_marketplace=lambda url: {"malicious": []}, notifier=lambda title, message: self.notes.append((title, message)))
        return code, out.getvalue()

    def test_reports_only_what_is_new(self):
        code, text = self.check([])
        self.assertIn("First check: 1 finding(s) recorded", text)  # the .vsix extension
        self.assertEqual((code, self.notes), (0, []))

        code, text = self.check([])
        self.assertIn("Nothing new since", text)
        self.assertEqual(code, 0)

        code, text = self.check([("npm", "undici", "5.28.4")])
        self.assertIn("1 new since", text)
        self.assertIn("undici 5.28.4", text)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.notes), 1)
        self.assertEqual(self.notes[0][0], "aeppo: REVIEW")

        code, text = self.check([])
        self.assertIn("Nothing new since", text)
        self.assertIn("1 fixed", text)

        history = [json.loads(line) for line in (self.state / "history.jsonl").read_text().splitlines()]
        self.assertEqual([(entry["new"], entry["fixed"], entry["first"]) for entry in history], [(0, 0, True), (0, 0, False), (1, 0, False), (0, 1, False)])

    def test_reports_new_startup_items(self):
        agents = self.fake.home / "Library" / "LaunchAgents"
        agents.mkdir(parents=True)
        (agents / "com.example.old.plist").write_bytes(plistlib.dumps({"Label": "com.example.old", "Program": "/Applications/Old.app/Contents/MacOS/Old"}))
        self.check([])
        code, text = self.check([])
        self.assertNotIn("startup item", text)
        (agents / "com.example.new.plist").write_bytes(plistlib.dumps({"Label": "com.example.new", "ProgramArguments": ["/Applications/New.app/Contents/MacOS/New", "--bg"]}))
        code, text = self.check([])
        self.assertEqual(code, 0)  # a new item alone does not change the exit code
        self.assertIn("1 new startup item(s) since", text)
        self.assertIn("  LaunchAgents com.example.new (~/Library/LaunchAgents/com.example.new.plist): /Applications/New.app/Contents/MacOS/New --bg", text)
        self.assertEqual(self.notes, [("aeppo: new startup item", "1 new startup item(s): LaunchAgents com.example.new (~/Library/LaunchAgents/com.example.new.plist)")])
        history = [json.loads(line) for line in (self.state / "history.jsonl").read_text().splitlines()]
        self.assertEqual([entry["new_startup"] for entry in history], [0, 0, 1])

    def test_state_from_an_older_version_is_a_baseline_for_startup_items(self):
        self.check([])
        state = json.loads((self.state / "last.json").read_text())
        del state["startup"]
        (self.state / "last.json").write_text(json.dumps(state))
        agents = self.fake.home / "Library" / "LaunchAgents"
        agents.mkdir(parents=True)
        (agents / "com.example.new.plist").write_bytes(plistlib.dumps({"Label": "com.example.new", "Program": "/Applications/New.app/Contents/MacOS/New"}))
        _code, text = self.check([])
        self.assertNotIn("startup item", text)

    def test_no_notification_without_notify(self):
        self.check([])
        self.check([("npm", "undici", "5.28.4")], notify=False)
        self.assertEqual(self.notes, [])

    def test_status(self):
        self.check([])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            watch.status(home=self.fake.home, env={"AEPPO_STATE_DIR": str(self.state)}, platform="darwin")
        self.assertIn("not installed", out.getvalue())
        self.assertIn("first check", out.getvalue())


class NotificationTests(unittest.TestCase):
    def test_text_is_passed_as_arguments(self):
        calls = []
        watch.notify_macos("aeppo", 'evil" & do shell script "x', runner=lambda command, **kwargs: calls.append(command))
        command = calls[0]
        self.assertEqual(command[0], "/usr/bin/osascript")
        self.assertEqual(command[-1], 'evil" & do shell script "x')  # an argument, never part of the script
        self.assertNotIn("evil", " ".join(command[1:-2]))


@unittest.skipUnless(hasattr(os, "getuid"), "POSIX only")
class InstallTests(unittest.TestCase):
    def test_install_and_uninstall(self):
        calls = []

        class Done:
            returncode = 0

        def runner(command, **kwargs):
            calls.append(command)
            return Done()

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / "code").mkdir()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = watch.install(projects=[home / "code"], hour=8, minute=30, home=home, env={}, runner=runner, platform="darwin", python="/venv/bin/python")
            self.assertEqual(code, 0)
            plist = plistlib.loads((home / "Library" / "LaunchAgents" / "dev.aeppo.watch.plist").read_bytes())
            self.assertEqual(plist["ProgramArguments"], ["/venv/bin/python", "-I", "-m", "aeppo", "watch", "run", "--notify", "--projects", str(home / "code")])
            self.assertEqual(plist["StartCalendarInterval"], {"Hour": 8, "Minute": 30})
            self.assertEqual(plist["WorkingDirectory"], str(home / "Library" / "Application Support" / "aeppo" / "watch"))
            self.assertEqual([command[1] for command in calls], ["bootout", "bootstrap"])
            self.assertNotIn(directory, out.getvalue())  # shown as ~

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watch.uninstall(home=home, runner=runner, platform="darwin"), 0)
            self.assertFalse((home / "Library" / "LaunchAgents" / "dev.aeppo.watch.plist").exists())

    def test_other_systems_get_a_cron_line_and_nothing_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = watch.install(home=directory, env={}, runner=lambda *a, **k: self.fail("ran a command"), platform="linux", python="/usr/bin/python3")
            self.assertEqual(code, 0)
            self.assertIn("0 9 * * * /usr/bin/python3 -I -m aeppo watch run --notify", out.getvalue())
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_rejects_bad_time(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(watch.install(hour=25, home=directory, env={}, runner=lambda *a, **k: None, platform="darwin"), 2)


if __name__ == "__main__":
    unittest.main()
