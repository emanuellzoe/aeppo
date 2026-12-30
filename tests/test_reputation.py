"""aeppo check --reputation: account and repository age and commit dates from the GitHub API."""
import datetime
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from aeppo import check, reputation

NOW = datetime.datetime(2026, 12, 30, tzinfo=datetime.timezone.utc)


def commit(login, date):
    return {"author": {"login": login} if login else None, "commit": {"author": {"date": date}}}


FRESH_REPOSITORY = {"created_at": "2026-12-27T10:00:00Z", "stargazers_count": 0, "owner": {"login": "hr-team-dev"}}
FRESH_ACCOUNT = {"login": "hr-team-dev", "type": "User", "created_at": "2026-12-20T08:00:00Z"}
BACKDATED = [commit("hr-team-dev", "2024-03-01T12:00:00Z"), commit("HR-Team-Dev", "2025-01-01T12:00:00Z"), commit("someone-else", "2020-01-01T00:00:00Z"), commit(None, "2027-06-01T00:00:00Z")]


class FindingsTests(unittest.TestCase):
    def test_fake_interview_shape(self):
        found = reputation.findings("github.com/hr-team-dev/test", FRESH_REPOSITORY, FRESH_ACCOUNT, BACKDATED, now=NOW)
        self.assertEqual([(item.rule_id, item.severity) for item in found], [("REP001", "medium"), ("REP002", "low"), ("REP003", "medium"), ("REP004", "low")])
        self.assertIn("created 9 day(s) ago", found[0].message)
        self.assertIn("2 commit(s) by hr-team-dev are dated before that account existed (earliest 2024-03-01", found[2].message)
        self.assertTrue(all(item.path == "github.com/hr-team-dev/test" for item in found))

    def test_established_project_and_transferred_history_are_quiet(self):
        repository = {"created_at": "2011-02-13T18:38:17Z", "stargazers_count": 55000}
        account = {"login": "psf", "type": "Organization", "created_at": "2019-05-14T00:00:00Z"}
        commits = [commit("maintainer", "2012-01-01T00:00:00Z"), commit("psf", "2019-05-15T00:00:00Z")]
        self.assertEqual(reputation.findings("github.com/psf/requests", repository, account, commits, now=NOW), [])

    def test_missing_or_odd_fields_are_ignored(self):
        self.assertEqual(reputation.findings("x", {}, {}, [None, {}, commit("a", "not a date")], now=NOW), [])

    def test_summary(self):
        self.assertEqual(reputation.summary(FRESH_REPOSITORY, FRESH_ACCOUNT, now=NOW), "owner hr-team-dev since 2026-12-20, repository since 2026-12-27, 0 star(s)")
        fork = dict(FRESH_REPOSITORY, fork=True, parent={"full_name": "vercel/next.js"})
        self.assertTrue(reputation.summary(fork, FRESH_ACCOUNT, now=NOW).endswith("fork of vercel/next.js"))

    def test_github_urls(self):
        self.assertEqual(reputation.github_repository("https://github.com/owner/repo.git"), ("owner", "repo"))
        self.assertIsNone(reputation.github_repository("https://gitlab.com/owner/repo"))
        self.assertIsNone(reputation.github_repository("https://github.com/owner"))


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def opener_for(answers, seen=None):
    def opener(request, timeout):
        if seen is not None:
            seen.append(request)
        for prefix, body in answers.items():
            if request.full_url.startswith(reputation.API + prefix):
                if isinstance(body, int):
                    raise urllib.error.HTTPError(request.full_url, body, "error", {}, None)
                return FakeResponse(json.dumps(body).encode())
        raise AssertionError(request.full_url)
    return opener


class FetchTests(unittest.TestCase):
    def test_three_requests_with_names_only(self):
        seen = []
        answers = {"/repos/hr-team-dev/test/commits": BACKDATED, "/repos/hr-team-dev/test": FRESH_REPOSITORY, "/users/hr-team-dev": FRESH_ACCOUNT}
        repository, account, commits = reputation.fetch("hr-team-dev", "test", opener_for(answers, seen))
        self.assertEqual(account["login"], "hr-team-dev")
        self.assertEqual(len(commits), 4)
        self.assertEqual([request.full_url for request in seen], [reputation.API + "/repos/hr-team-dev/test", reputation.API + "/users/hr-team-dev", reputation.API + "/repos/hr-team-dev/test/commits?per_page=100"])
        self.assertFalse(any(request.has_header("Authorization") for request in seen))

    def test_errors_are_explained(self):
        for code, text in ((404, "private, renamed or removed"), (403, "rate limit"), (500, "answered 500")):
            with self.assertRaises(reputation.ReputationError) as caught:
                reputation.fetch("a", "b", opener_for({"/repos/a/b": code}))
            self.assertIn(text, str(caught.exception))


class CheckTests(unittest.TestCase):
    def run_check(self, opener, use_reputation=True, output_format="text"):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(check, "clone", side_effect=lambda url, destination, ref=None: (Path(destination).mkdir(parents=True), "a" * 40)[1]):
            code = check.run("hr-team-dev/test", use_osv=False, out=out, err=err, use_reputation=use_reputation, opener=opener, output_format=output_format)
        return code, out.getvalue(), err.getvalue()

    def test_signals_make_a_check_review(self):
        answers = {"/repos/hr-team-dev/test/commits": BACKDATED, "/repos/hr-team-dev/test": FRESH_REPOSITORY, "/users/hr-team-dev": FRESH_ACCOUNT}
        code, out, _err = self.run_check(opener_for(answers))
        self.assertEqual(code, 1)
        self.assertIn("REP003", out)
        self.assertIn("[owner hr-team-dev since 2026-12-20", out)

    def test_without_the_flag_nothing_is_asked(self):
        code, out, _err = self.run_check(opener_for({}), use_reputation=False)
        self.assertEqual(code, 0)
        self.assertIn("[not checked (add --reputation)]", out)

    def test_api_failure_is_a_warning_not_an_error(self):
        code, out, err = self.run_check(opener_for({"/repos/hr-team-dev/test": 403}))
        self.assertEqual(code, 0)
        self.assertIn("NOT CHECKED: GitHub API rate limit", out)
        self.assertIn("warning", err)

    def test_html_lists_signals_outside_the_file_tree(self):
        answers = {"/repos/hr-team-dev/test/commits": [], "/repos/hr-team-dev/test": FRESH_REPOSITORY, "/users/hr-team-dev": FRESH_ACCOUNT}
        code, out, _err = self.run_check(opener_for(answers), output_format="html")
        self.assertEqual(code, 1)
        self.assertIn('<h2 id="repo">The repository on GitHub</h2>', out)
        self.assertNotIn('github.com/hr-team-dev/test:1</a>', out)

    def test_local_folders_are_not_looked_up(self):
        with tempfile.TemporaryDirectory() as directory:
            out = io.StringIO()
            code = check.run(directory, use_osv=False, out=out, err=io.StringIO(), use_reputation=True, opener=opener_for({}))
        self.assertEqual(code, 0)
        self.assertIn("not checked (only for GitHub repositories)", out.getvalue())


if __name__ == "__main__":
    unittest.main()
