"""Refresh the popular package lists that DEP008 (typosquatted dependency names) compares against.

    python3 scripts/update_popular.py

Downloads two public data sets and writes plain-text lists, most popular first, to aeppo/data/:

- npm: the npm-high-impact package by Titus Wormer (MIT), packages with a million or more weekly
  downloads or many dependents. Its tarball is read as data; nothing from it is run.
- PyPI: the 30-day download ranking published by Hugo van Kemenade (hugovk/top-pypi-packages).

Only package names are kept. Review the diff before committing: a name that disappears stops being
protected, and a new name becomes one that look-alikes are compared with.
"""
import io
import json
import re
import tarfile
import urllib.request
from pathlib import Path

NPM_META = "https://registry.npmjs.org/npm-high-impact/latest"
PYPI_TOP = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
OUTPUT = Path(__file__).resolve().parent.parent / "aeppo" / "data"
_NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
_PYPI_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$")


def _get(url):
    request = urllib.request.Request(url, headers={"User-Agent": "aeppo-update-popular"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def npm_names():
    meta = json.loads(_get(NPM_META))
    archive = tarfile.open(fileobj=io.BytesIO(_get(meta["dist"]["tarball"])), mode="r:gz")
    member = archive.extractfile("package/lib/top.js")
    text = member.read().decode("utf-8")
    names = re.findall(r"'([^'\\]+)'", text)
    return meta["version"], [name for name in names if _NPM_NAME.match(name)]


def pypi_names():
    data = json.loads(_get(PYPI_TOP))
    names = [re.sub(r"[-_.]+", "-", row["project"]).lower() for row in data["rows"]]
    return data.get("last_update", ""), [name for name in names if _PYPI_NAME.match(name)]


def _write(path, source, names):
    seen, ordered = set(), []
    for name in names:
        if name not in seen:
            seen.add(name)
            ordered.append(name)
    path.write_text("# {}\n# {} names, most popular first. Regenerate with scripts/update_popular.py.\n{}\n".format(
        source, len(ordered), "\n".join(ordered)), encoding="utf-8")
    print("{}: {} names".format(path.name, len(ordered)))


def main():
    OUTPUT.mkdir(exist_ok=True)
    version, names = npm_names()
    _write(OUTPUT / "popular-npm.txt", "npm-high-impact {} (MIT, Titus Wormer)".format(version), names)
    updated, names = pypi_names()
    _write(OUTPUT / "popular-pypi.txt", "hugovk/top-pypi-packages, 30-day downloads, updated {}".format(updated), names)


if __name__ == "__main__":
    main()
