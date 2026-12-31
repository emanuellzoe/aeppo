"""Dependency names one typo away from a popular package (DEP008).

Typosquatting registers ``reqeusts`` or ``expresss`` next to ``requests`` and ``express`` and waits
for a mistyped install; fake "coding test" repositories list such names on purpose. A declared
dependency is reported when it is not a popular package itself and one edit (a letter added,
removed, replaced, or two neighbours swapped) turns it into one of the most popular packages.

The lists in ``aeppo/data`` are offline and ranked (see scripts/update_popular.py): the whole list
counts as known names, only the top of it as names worth imitating. Short names are not compared,
because almost every short name is one letter from another.
"""
import json
import re
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).resolve().parent / "data"
TARGETS = {"npm": 10000, "PyPI": 5000}
MIN_LENGTH = 5


def python_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


@lru_cache(maxsize=None)
def _ranked(ecosystem):
    path = _DATA / ("popular-npm.txt" if ecosystem == "npm" else "popular-pypi.txt")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ()
    return tuple(line.strip() for line in lines if line.strip() and not line.startswith("#"))


def _deletes(word):
    return {word[:index] + word[index + 1:] for index in range(len(word))} | {word}


@lru_cache(maxsize=None)
def _index(ecosystem):
    """Map every target name, and each with one character removed, to the targets it came from."""
    index = {}
    for rank, name in enumerate(_ranked(ecosystem)[:TARGETS[ecosystem]]):
        if len(name) >= MIN_LENGTH:
            for variant in _deletes(name):
                index.setdefault(variant, []).append((rank, name))
    return index


@lru_cache(maxsize=None)
def _known(ecosystem):
    return frozenset(_ranked(ecosystem))


_ROWS = ("1234567890-", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_KEY_POSITION = {key: (row, column) for row, keys in enumerate(_ROWS) for column, key in enumerate(keys)}
_SEPARATORS = set("-_.")
_LOOKALIKE = {frozenset(pair) for pair in ("l1", "li", "o0", "il", "uv", "mn")}


def _near_keys(first, second):
    """True for keys a finger slips between on a QWERTY keyboard, look-alike characters, or separators."""
    if {first, second} <= _SEPARATORS or frozenset((first, second)) in _LOOKALIKE:
        return True
    if first not in _KEY_POSITION or second not in _KEY_POSITION:
        return False
    (row_a, column_a), (row_b, column_b) = _KEY_POSITION[first], _KEY_POSITION[second]
    return abs(row_a - row_b) <= 1 and abs(column_a - column_b) <= 1


def typo(name, target):
    """True when ``name`` is ``target`` with one slip of the kind people make when typing it.

    Two neighbouring letters swapped, one letter left out, one letter typed twice or next to a key
    it neighbours on the keyboard, a separator added, dropped or changed. Unrelated one-letter
    changes (``watch``/``batch``, ``level``/``leven``) are usually different, real packages.
    """
    if name == target or abs(len(name) - len(target)) > 1:
        return False
    # A name that only adds or drops a plural s (prompt, prompts) or changes the first letter
    # (is-glob, js-glob) is far more often another real package than a typo.
    shorter, longer = sorted((name, target), key=len)
    if longer == shorter + "s" and not shorter.endswith("s"):
        return False
    if len(name) == len(target):
        diff = [index for index in range(len(name)) if name[index] != target[index]]
        if len(diff) == 2:
            first, second = diff
            return second == first + 1 and name[first] == target[second] and name[second] == target[first]
        return len(diff) == 1 and diff[0] > 0 and _near_keys(name[diff[0]], target[diff[0]])
    if len(name) < len(target):
        # A letter left out (expres for express) or a separator dropped (crossenv for cross-env).
        return any(target[:index] + target[index + 1:] == name for index in range(1, len(target)))
    for index in range(len(name)):
        if index == 0 and name[0] != name[1]:
            continue
        if name[:index] + name[index + 1:] == target:
            extra = name[index]
            neighbours = name[index - 1:index] + name[index + 1:index + 2]
            if extra in _SEPARATORS or any(extra == other or _near_keys(extra, other) for other in neighbours):
                return True
    return False


def _harmless(name, target):
    # Versioned forks and ports (vue2, react-17, py-yaml3) differ by a trailing digit.
    if name.rstrip("0123456789") == target.rstrip("0123456789"):
        return True
    return False


def lookalike(ecosystem, name):
    """Return the popular package ``name`` imitates, or None."""
    name = python_name(name) if ecosystem == "PyPI" else name.lower()
    if len(name) < MIN_LENGTH or name in _known(ecosystem):
        return None
    index = _index(ecosystem)
    candidates = sorted({target for variant in _deletes(name) for target in index.get(variant, ())})
    for _rank, target in candidates:
        if typo(name, target) and not _harmless(name, target):
            return target
    return None


def _message(name, target):
    return "Dependency '{}' is one letter away from the popular package '{}' and is not a popular package itself; check that it is the one you meant.".format(name, target)


def _line_of(lines, needle, default=1):
    return next((number for number, text in enumerate(lines, start=1) if needle in text), default)


def package_json(lines):
    """Return [(line, message)] for look-alike names in package.json dependency sections."""
    try:
        package = json.loads("\n".join(lines))
    except ValueError:
        return []
    if not isinstance(package, dict):
        return []
    found = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        dependencies = package.get(section)
        if not isinstance(dependencies, dict):
            continue
        for key, spec in dependencies.items():
            name = key
            # "alias": "npm:real-name@1" installs real-name.
            if isinstance(spec, str) and spec.startswith("npm:"):
                name = spec[4:]
                if "@" in name[1:]:
                    name = name[:name.index("@", 1)]
            target = lookalike("npm", name)
            if target:
                found.append((_line_of(lines, json.dumps(key)), _message(name, target)))
    return sorted(found)


_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def requirements(lines):
    """Return [(line, message)] for look-alike names in a requirements file."""
    found = []
    for number, raw in enumerate(lines, start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+")) or " @ " in line:
            continue
        match = _REQUIREMENT.match(line)
        target = match and lookalike("PyPI", match.group(1))
        if target:
            found.append((number, _message(match.group(1), target)))
    return found


_PYPROJECT_ARRAY = re.compile(r"^\s*(?:dependencies|requires|[A-Za-z0-9_-]+)\s*=\s*\[")
_PYPROJECT_SECTION = re.compile(r"^\s*\[(project|project\.optional-dependencies|build-system|dependency-groups|tool\.poetry(?:\.group\.[^.\]]+)?\.(?:dev-)?dependencies)\]\s*$")


def pyproject(lines):
    """Return [(line, message)] for look-alike names in pyproject.toml dependency lists."""
    found, section, in_array = [], None, False
    for number, raw in enumerate(lines, start=1):
        line = raw.split("#", 1)[0]
        stripped = line.strip()
        if stripped.startswith("["):
            if not in_array:
                match = _PYPROJECT_SECTION.match(stripped)
                section = match.group(1) if match else None
                continue
        if not section:
            continue
        names = []
        if section.startswith("tool.poetry"):
            match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=", stripped)
            if match and match.group(1).lower() != "python":
                names.append(match.group(1))
        else:
            if not in_array and _PYPROJECT_ARRAY.match(line):
                if section == "project" and not re.match(r"^\s*dependencies\s*=", line):
                    continue
                in_array = True
                line = line.split("[", 1)[1]
            if in_array:
                strings = re.findall(r""""([^"]*)"|'([^']*)'""", line)
                names.extend(match.group(1) for match in (re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", double or single) for double, single in strings) if match)
                # Brackets inside the strings ("requests[socks]") do not close the array.
                if "]" in re.sub(r""""[^"]*"|'[^']*'""", "", line):
                    in_array = False
        for name in names:
            target = lookalike("PyPI", name)
            if target:
                found.append((number, _message(name, target)))
    return found
