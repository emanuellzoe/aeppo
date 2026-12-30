"""Signals about a GitHub repository and its owner (``aeppo check --reputation``).

Fake "coding test" repositories sent by recruiters share a shape: an account made days ago, a
repository made days ago, and history dated earlier to look established. The code can look fine;
the account cannot. These signals come from three unauthenticated GitHub API requests that send
only the owner and repository name: the repository, its owner, and its latest 100 commits.

A signal is never proof. They are at most medium, so on their own they make a check say REVIEW,
never DANGER.
"""
import datetime
import json
import urllib.error
import urllib.parse
import urllib.request

from aeppo import __version__
from aeppo.findings import make_finding

API = "https://api.github.com"
_TIMEOUT = 20
NEW_ACCOUNT_DAYS = 30
NEW_REPOSITORY_DAYS = 14
_SLACK = datetime.timedelta(days=1)


class ReputationError(Exception):
    pass


def github_repository(url):
    """Return (owner, repo) for a https://github.com/OWNER/REPO URL, else None."""
    parsed = urllib.parse.urlsplit(url)
    parts = [part for part in parsed.path.split("/") if part]
    if parsed.hostname not in {"github.com", "www.github.com"} or len(parts) < 2:
        return None
    return parts[0], parts[1][:-4] if parts[1].endswith(".git") else parts[1]


def _get(path, opener):
    request = urllib.request.Request(API + path, headers={"Accept": "application/vnd.github+json", "User-Agent": "aeppo/{} (+https://github.com/emanuellzoe/aeppo)".format(__version__)})
    try:
        with opener(request, timeout=_TIMEOUT) as response:
            return json.loads(response.read(4 * 1024 * 1024).decode("utf-8"))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise ReputationError("GitHub does not show this repository (private, renamed or removed)")
        if error.code in {403, 429}:
            raise ReputationError("GitHub API rate limit reached; try again later")
        raise ReputationError("GitHub API answered {}".format(error.code))
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ReputationError("could not reach the GitHub API: {}".format(getattr(error, "reason", error)))


def fetch(owner, repo, opener=None):
    """Return (repository, owner account, commits) as GitHub API JSON."""
    opener = opener or urllib.request.urlopen
    quoted = "/{}/{}".format(urllib.parse.quote(owner, safe=""), urllib.parse.quote(repo, safe=""))
    repository = _get("/repos" + quoted, opener)
    login = (repository.get("owner") or {}).get("login") or owner
    account = _get("/users/" + urllib.parse.quote(login, safe=""), opener)
    commits = _get("/repos" + quoted + "/commits?per_page=100", opener)
    return repository, account, commits if isinstance(commits, list) else []


def _time(text):
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return None


def _days(delta):
    return max(0, delta.days)


def findings(location, repository, account, commits, now=None):
    """Return REP findings for the repository at ``location`` (shown as the finding path)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    login = account.get("login") or ""
    kind = "organization" if account.get("type") == "Organization" else "account"
    found = []
    account_created = _time(account.get("created_at"))
    if account_created and now - account_created < datetime.timedelta(days=NEW_ACCOUNT_DAYS):
        found.append(make_finding(location, 1, "REP001", "The owner's GitHub {} {} was created {} day(s) ago ({}).".format(
            kind, login, _days(now - account_created), account_created.date().isoformat())))
    repository_created = _time(repository.get("created_at"))
    if repository_created and now - repository_created < datetime.timedelta(days=NEW_REPOSITORY_DAYS):
        found.append(make_finding(location, 1, "REP002", "The repository was created {} day(s) ago ({}).".format(
            _days(now - repository_created), repository_created.date().isoformat())))
    backdated, future = [], []
    for item in commits:
        if not isinstance(item, dict):
            continue
        details = item.get("commit") or {}
        author_date = _time((details.get("author") or {}).get("date"))
        if not author_date:
            continue
        author_login = (item.get("author") or {}).get("login") or ""
        if account_created and author_login.lower() == login.lower() and author_date < account_created - _SLACK:
            backdated.append(author_date)
        if author_date > now + _SLACK:
            future.append(author_date)
    if backdated:
        found.append(make_finding(location, 1, "REP003", "{} commit(s) by {} are dated before that account existed (earliest {}, account created {}); the history was written with false dates.".format(
            len(backdated), login, min(backdated).date().isoformat(), account_created.date().isoformat())))
    if future:
        found.append(make_finding(location, 1, "REP004", "{} commit(s) are dated in the future (latest {}).".format(len(future), max(future).date().isoformat())))
    return found


def summary(repository, account, now=None):
    """One line for the report: owner, ages and popularity, from the data already fetched."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    account_created = _time(account.get("created_at"))
    repository_created = _time(repository.get("created_at"))
    parts = []
    if account_created:
        parts.append("owner {} since {}".format(account.get("login", "?"), account_created.date().isoformat()))
    if repository_created:
        parts.append("repository since {}".format(repository_created.date().isoformat()))
    parts.append("{} star(s)".format(repository.get("stargazers_count", 0)))
    if repository.get("fork"):
        parts.append("fork of {}".format((repository.get("parent") or {}).get("full_name", "another repository")))
    return ", ".join(parts)
