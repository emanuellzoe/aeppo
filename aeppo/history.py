"""Infected files on branches and tags that are not checked out (``aeppo scan --branches``).

Worms such as the PolinRider campaign commit or force-push their loader to every branch they can
reach, keeping the original author and date, so a scan of the working tree misses copies on other
branches. This reads the tip of every local branch, remote-tracking branch and tag straight from
the object database (``git ls-tree`` and ``git cat-file --batch``): nothing is checked out, and no
hook, filter, textconv or fsmonitor runs. In a partial clone, file contents that were never
downloaded are skipped and counted, never fetched (GIT_NO_LAZY_FETCH, git 2.44+; older git skips
partial clones entirely). Files the same as in the checked-out commit are left to
the ordinary scan. Only the infection rules run here (MAL002, OBF003, BIN002), because other
findings on old branches are rarely actionable.
"""
import fnmatch
import hashlib
import os
import re
import subprocess
from pathlib import PurePosixPath

from aeppo import rules_opaque
from aeppo.findings import make_finding

_GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false"]
_SKIPPED_PARTS = {"node_modules", ".git", "vendor", "dist", "build", ".next"}
# The files these worms rewrite: JavaScript and TypeScript sources and configs, components, the
# editor task file, and assets that can hide a loader.
_TEXT_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"}
_TEXT_NAMES = {".vscode/tasks.json"}
MAX_REFS = 500
MAX_TOTAL_BYTES = 256 * 1024 * 1024
# Cheap byte checks before decoding: every finding here needs one of these.
_PADDING = (b" " * 150, b"\t" * 150)
_MARKER_HINTS = (b"global", b"_$_" + b"1e42")  # split so this file carries no marker


def _environment():
    return dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1")


def _git(target, *arguments, data=None, runner=subprocess.run):
    result = runner(["git"] + _GIT_SAFE + ["-C", str(target)] + list(arguments), input=data, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, timeout=120, check=False, env=_environment())
    if result.returncode != 0:
        raise OSError("git {} failed".format(arguments[0]))
    return result.stdout


def refs(target, runner=subprocess.run):
    """Return the branch and tag names to read, short form (``main``, ``origin/feature``, ``v1.0``)."""
    output = _git(target, "for-each-ref", "--format=%(refname:short)%00%(objecttype)%00%(symref)", "refs/heads", "refs/remotes", "refs/tags", runner=runner)
    names = []
    for line in output.decode("utf-8", "replace").splitlines():
        name, kind, symref = (line.split("\0") + ["", ""])[:3]
        # origin/HEAD points at another ref; a tag may point at a blob or tree.
        if name and not symref and kind in {"commit", "tag"}:
            names.append(name)
    return names[:MAX_REFS]


def _lazy_fetch_possible(target, runner):
    """True when reading this repository could download objects and git cannot be told not to."""
    try:
        version = re.search(rb"(\d+)\.(\d+)", _git(target, "--version", runner=runner))
        promisor = _git(target, "config", "--get-regexp", r"^(remote\..*\.promisor|extensions\.partialclone)$", runner=runner)
    except OSError:
        return False  # config exits 1 when nothing matches: not a partial clone
    return bool(promisor.strip()) and (not version or (int(version.group(1)), int(version.group(2))) < (2, 44))


_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def _changed(target, base, ref, runner):
    """Return {path: blob id} for files added or changed on ``ref`` compared with ``base``.

    diff-tree compares trees by id, so folders that are the same on both sides are skipped
    without being read; sizes are not asked for, because that would read every object.
    """
    output = _git(target, "diff-tree", "-r", "-z", "--no-renames", "--diff-filter=AMT", base, ref + "^{commit}", runner=runner)
    fields = output.split(b"\0")
    entries = {}
    for index in range(0, len(fields) - 1, 2):
        meta = fields[index].split()
        # :old-mode new-mode old-id new-id status; 100644/100755 are files, 120000 links, 160000 submodules.
        if len(meta) == 5 and meta[1] in (b"100644", b"100755"):
            entries[fields[index + 1].decode("utf-8", "replace")] = meta[3].decode("ascii")
    return entries


def _sizes(target, ids, runner):
    """Return {blob id: size} for blobs present locally; missing (not downloaded) ones are left out."""
    if not ids:
        return {}
    output = _git(target, "cat-file", "--batch-check", data=("\n".join(ids) + "\n").encode("ascii"), runner=runner)
    sizes = {}
    for line in output.decode("ascii", "replace").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob" and parts[2].isdigit():
            sizes[parts[0]] = int(parts[2])
    return sizes


def _wanted(path, excludes):
    pure = PurePosixPath(path)
    suffix = pure.suffix.lower()
    if suffix not in _TEXT_SUFFIXES and suffix not in rules_opaque.DISGUISE_SUFFIXES and not any(path.endswith(name) for name in _TEXT_NAMES):
        return False
    if any(part in _SKIPPED_PARTS for part in pure.parts[:-1]):
        return False
    return not any(fnmatch.fnmatch(path, pattern) for pattern in excludes)


def _read_blobs(target, ids, runner):
    """Return {blob id: bytes} using one ``git cat-file --batch`` call."""
    if not ids:
        return {}
    output = _git(target, "cat-file", "--batch", data=("\n".join(ids) + "\n").encode("ascii"), runner=runner)
    blobs, position = {}, 0
    while position < len(output):
        end = output.index(b"\n", position)
        header = output[position:end].split()
        position = end + 1
        if len(header) == 3:
            size = int(header[2])
            blobs[header[0].decode("ascii")] = output[position:position + size]
            position += size + 1
    return blobs


def _blob_findings(path, data):
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in rules_opaque.DISGUISE_SUFFIXES:
        if not rules_opaque.disguised_text(data[:rules_opaque.HEADER_BYTES]):
            return []
    elif not any(hint in data for hint in _PADDING + _MARKER_HINTS):
        return []
    text = data.decode("utf-8", "replace")
    lines = text.splitlines()
    if suffix in rules_opaque.DISGUISE_SUFFIXES:
        return rules_opaque.disguise_findings(path, text) + rules_opaque.campaign_findings(lines)
    return rules_opaque.campaign_findings(lines) + rules_opaque.hidden_code_findings(lines)


def scan(target, max_file_size=1024 * 1024, excludes=(), errors=None, runner=subprocess.run):
    """Return findings for files on other branches and tags that differ from HEAD.

    Each infected file version is reported once, at the first branch that carries it, with the
    number of other branches and tags carrying the same content.
    """
    if not os.path.exists(os.path.join(str(target), ".git")):
        return []
    try:
        if _lazy_fetch_possible(target, runner):
            if errors is not None:
                errors.append("{}: partial clone; other branches not read, because this git (before 2.44) could download missing files".format(target))
            return []
        names = refs(target, runner)
        try:
            base = _git(target, "rev-parse", "--verify", "-q", "HEAD^{tree}", runner=runner).decode("ascii").strip()
        except OSError:
            base = _EMPTY_TREE  # no commit yet
        where = {}
        for name in names:
            for path, blob in sorted(_changed(target, base, name, runner).items()):
                if _wanted(path, excludes):
                    where.setdefault(blob, []).append((name, path))
        sizes = _sizes(target, sorted(where), runner)
        missing = len(where) - len(sizes)
        if missing and errors is not None:
            errors.append("{}: {} file version(s) on other branches are not downloaded (partial clone) and were not checked".format(target, missing))
        where = {blob: places for blob, places in where.items() if sizes.get(blob, max_file_size + 1) <= max_file_size}
        chosen, total = [], 0
        for blob in sorted(where, key=lambda item: sizes[item]):
            if total + sizes[blob] > MAX_TOTAL_BYTES:
                if errors is not None:
                    errors.append("{}: other branches hold more than {} MB of changed files; the largest {} were not checked".format(target, MAX_TOTAL_BYTES // (1024 * 1024), len(where) - len(chosen)))
                break
            chosen.append(blob)
            total += sizes[blob]
        where = {blob: where[blob] for blob in chosen}
        blobs = _read_blobs(target, sorted(where), runner)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        if errors is not None:
            errors.append("{}: could not read other branches: {}".format(target, error))
        return []
    found = []
    for blob, places in sorted(where.items(), key=lambda item: item[1][0]):
        name, path = places[0]
        others = len({ref for ref, _path in places}) - 1
        for line, rule_id, severity, message in _blob_findings(path, blobs.get(blob, b"")):
            also = " Also on {} other branch(es) or tag(s).".format(others) if others else ""
            finding = make_finding(path, line, rule_id, "On branch {} (not checked out): {}{}".format(name, message, also))
            if severity:
                finding.severity = severity
            finding.fingerprint = hashlib.sha256("{}\0{}\0{}".format(rule_id, blob, line).encode("ascii")).hexdigest()[:16]
            found.append(finding)
    return found
