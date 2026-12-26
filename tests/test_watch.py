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
        where = "~" + os.sep + os.path.join("Library", "LaunchAgents", "com.example.new.plist")  # the system's separator
        self.assertIn("  LaunchAgents com.example.new ({}): /Applications/New.app/Contents/MacOS/New --bg".format(where), text)
        self.assertEqual(self.notes, [("aeppo: new startup item", "1 new startup item(s): LaunchAgents com.example.new ({})".format(where))])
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


class InstallTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "getuid"), "LaunchAgent installation needs a POSIX uid")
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
                code = watch.install(home=directory, env={}, runner=lambda *a, **k: self.fail("ran a command"), platform="freebsd13", python="/usr/bin/python3")
            self.assertEqual(code, 0)
            self.assertIn("0 9 * * * /usr/bin/python3 -I -m aeppo watch run --notify", out.getvalue())
            self.assertEqual(list(Path(directory).iterdir()), [])

    def recorder(self, returncode=0):
        calls = []

        class Done:
            pass

        def runner(command, **_kwargs):
            calls.append(command)
            done = Done()
            done.returncode = returncode
            return done
        return calls, runner

    def test_linux_systemd_user_timer(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            (home / "my code").mkdir()
            calls, runner = self.recorder()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = watch.install(projects=[home / "my code"], hour=7, minute=5, home=home, env={}, runner=runner, platform="linux", python="/opt/py 3/bin/python3")
            self.assertEqual(code, 0)
            units = home / ".config" / "systemd" / "user"
            service = (units / "aeppo-watch.service").read_text()
            timer = (units / "aeppo-watch.timer").read_text()
            self.assertIn('ExecStart="/opt/py 3/bin/python3" "-I" "-m" "aeppo" "watch" "run" "--notify" "--projects" {}'.format(watch._systemd_quote(str(home / "my code"))), service)
            self.assertIn("Type=oneshot", service)
            self.assertIn("WorkingDirectory=", service)
            self.assertIn("OnCalendar=*-*-* 07:05:00", timer)
            self.assertIn("Persistent=true", timer)
            self.assertEqual(calls, [["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", "aeppo-watch.timer"]])
            self.assertIn("07:05", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                watch.status(home=home, env={"AEPPO_STATE_DIR": str(home / "state")}, platform="linux")
            self.assertIn("installed ({})".format(os.path.join("~", ".config", "systemd", "user", "aeppo-watch.timer")), out.getvalue())
            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watch.uninstall(home=home, runner=runner, platform="linux", env={}), 0)
            self.assertFalse((units / "aeppo-watch.timer").exists())
            self.assertEqual(calls[0], ["systemctl", "--user", "disable", "--now", "aeppo-watch.timer"])

    def test_systemd_escapes_and_failure_cleans_up(self):
        self.assertEqual(watch._systemd_quote('a"b\\c%d$e'), '"a\\"b\\\\c%%d$$e"')
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            calls, runner = self.recorder(returncode=1)  # no systemd for this user (WSL, containers)
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                code = watch.install(home=home, env={}, runner=runner, platform="linux", python="/usr/bin/python3")
            self.assertEqual(code, 2)
            self.assertIn("cron", err.getvalue())
            self.assertIn("* * * /usr/bin/python3 -I -m aeppo watch run --notify", out.getvalue())
            self.assertEqual(list((home / ".config" / "systemd" / "user").iterdir()), [])

    def test_windows_task_scheduler(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            calls, runner = self.recorder()
            env = {"LOCALAPPDATA": str(home / "AppData" / "Local")}
            with contextlib.redirect_stdout(io.StringIO()):
                code = watch.install(hour=21, minute=0, home=home, env=env, runner=runner, platform="win32", python="C:\\Program Files\\Python\\python.exe")
            self.assertEqual(code, 0)
            self.assertEqual(calls, [["schtasks", "/Create", "/F", "/SC", "DAILY", "/TN", "aeppo-watch", "/ST", "21:00", "/TR",
                                      '"C:\\Program Files\\Python\\python.exe" -I -m aeppo watch run --notify']])
            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                watch.status(home=home, env=env, platform="win32", runner=runner)
            self.assertIn("Task Scheduler task aeppo-watch", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):
                watch.uninstall(home=home, runner=runner, platform="win32", env=env)
            self.assertEqual(calls[-1], ["schtasks", "/Delete", "/F", "/TN", "aeppo-watch"])
            long_paths = [home / ("p" * 120) / str(index) for index in range(2)]
            for path in long_paths:
                path.mkdir(parents=True)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(watch.install(projects=long_paths, home=home, env=env, runner=runner, platform="win32", python="python"), 2)
            self.assertIn("261", err.getvalue())

    def test_linux_notification_uses_arguments(self):
        calls, runner = self.recorder()
        from unittest import mock
        with mock.patch("shutil.which", return_value="/usr/bin/notify-send"):
            watch.notify_linux("aeppo: REVIEW", "$(echo hi) 1 new finding", runner=runner)
        self.assertEqual(calls, [["/usr/bin/notify-send", "--app-name=aeppo", "--", "aeppo: REVIEW", "$(echo hi) 1 new finding"]])
        with mock.patch("shutil.which", return_value=None):
            watch.notify_linux("t", "m", runner=lambda *a, **k: self.fail("ran without notify-send"))

    def test_rejects_bad_time(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(watch.install(hour=25, home=directory, env={}, runner=lambda *a, **k: None, platform="darwin"), 2)


if __name__ == "__main__":
    unittest.main()
