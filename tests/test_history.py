"""aeppo scan --branches: infected files on branches and tags that are not checked out."""
import contextlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from aeppo import cli, history

TAG = "global['" + "!" + "']='" + "4-19" + "28'"
GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_NOSYSTEM="1")


def git(repo, *arguments):
    subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-C", str(repo)] + list(arguments),
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=GIT_ENV)


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class BranchScanTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.repo = Path(self.directory.name)
        git(self.repo, "init", "-q")
        write(self.repo / "next.config.js", "module.exports = {};\n")
        write(self.repo / "README.md", "demo\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "init")

    def tearDown(self):
        self.directory.cleanup()

    def infect(self, branch, path="next.config.js", text=None):
        git(self.repo, "checkout", "-q", "-b", branch, "main")
        write(self.repo / path, text or "module.exports = {};" + " " * 200 + TAG + ";run();\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "update deps")
        git(self.repo, "checkout", "-q", "main")

    def test_clean_repository_has_no_findings(self):
        git(self.repo, "checkout", "-q", "-b", "feature")
        write(self.repo / "src" / "app.js", "export const a = 1;\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "feature")
        git(self.repo, "checkout", "-q", "main")
        self.assertEqual(history.scan(self.repo), [])

    def test_infected_branches_are_reported_once_with_a_count(self):
        self.infect("feature")
        git(self.repo, "tag", "v1", "feature")
        found = history.scan(self.repo)
        self.assertEqual(sorted(item.rule_id for item in found), ["MAL002", "OBF003"])
        self.assertTrue(all(item.path == "next.config.js" for item in found))
        self.assertIn("On branch feature (not checked out)", found[0].message)
        self.assertIn("Also on 1 other branch(es) or tag(s)", found[0].message)
        self.assertEqual(len({item.fingerprint for item in found}), 2)

    def test_disguised_font_and_ignored_places(self):
        self.infect("assets", "public/fonts/fa-solid-400.woff2", "module.exports = {};\n")
        self.infect("deps", "node_modules/pkg/index.js", TAG + ";\n")
        self.infect("docs", "notes.md", TAG + "\n")
        found = history.scan(self.repo)
        self.assertEqual([(item.path, item.rule_id) for item in found], [("public/fonts/fa-solid-400.woff2", "BIN002")])

    def test_files_matching_head_are_left_to_the_ordinary_scan(self):
        write(self.repo / "next.config.js", "module.exports = {};" + " " * 200 + "run();\n")
        git(self.repo, "commit", "-q", "-am", "infected on main too")
        git(self.repo, "branch", "copy")
        self.assertEqual(history.scan(self.repo), [])

    def test_excludes_and_size_limit(self):
        self.infect("feature")
        self.assertEqual(history.scan(self.repo, excludes=["next.config.js"]), [])
        self.assertEqual(history.scan(self.repo, max_file_size=10), [])

    def test_cli_flag(self):
        self.infect("feature")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            without = cli.main(["scan", str(self.repo), "--no-config"])
        self.assertEqual(without, 0)
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            with_branches = cli.main(["scan", str(self.repo), "--no-config", "--branches"])
        self.assertEqual(with_branches, 1)
        self.assertIn("On branch feature", output.getvalue())


class PartialCloneTests(unittest.TestCase):
    def fake_git(self, version, promisor):
        calls = []

        def runner(command, **options):
            calls.append(command)
            self.assertEqual(options["env"]["GIT_NO_LAZY_FETCH"], "1")
            if "--version" in command:
                return subprocess.CompletedProcess(command, 0, stdout=version)
            if "config" in command:
                return subprocess.CompletedProcess(command, 0 if promisor else 1, stdout=b"remote.origin.promisor true\n" if promisor else b"")
            if "for-each-ref" in command:
                return subprocess.CompletedProcess(command, 0, stdout=b"feature\0commit\0\n")
            if "rev-parse" in command:
                return subprocess.CompletedProcess(command, 0, stdout=b"a" * 40 + b"\n")
            if "diff-tree" in command:
                meta = b":100644 100644 " + b"0" * 40 + b" " + b"b" * 40 + b" M"
                return subprocess.CompletedProcess(command, 0, stdout=meta + b"\0app.js\0")
            if "--batch-check" in command:
                return subprocess.CompletedProcess(command, 0, stdout=b"b" * 40 + b" missing\n")
            return subprocess.CompletedProcess(command, 0, stdout=b"")
        return runner, calls

    def scan(self, version, promisor):
        runner, calls = self.fake_git(version, promisor)
        errors = []
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / ".git").mkdir()
            found = history.scan(directory, errors=errors, runner=runner)
        return found, errors, calls

    def test_old_git_skips_partial_clones(self):
        found, errors, calls = self.scan(b"git version 2.39.5\n", True)
        self.assertEqual(found, [])
        self.assertIn("partial clone", errors[0])
        self.assertFalse(any("diff-tree" in command for command in calls))

    def test_missing_objects_are_counted_not_fetched(self):
        found, errors, calls = self.scan(b"git version 2.50.1\n", True)
        self.assertEqual(found, [])
        self.assertIn("1 file version(s) on other branches are not downloaded", errors[0])
        self.assertFalse(any(command[-2:] == ["cat-file", "--batch"] for command in calls))


if __name__ == "__main__":
    unittest.main()
