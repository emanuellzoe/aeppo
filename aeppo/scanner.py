"""File discovery, suppression, fingerprints and baselines; dispatches each file to its rules.

Rule logic lives in the ``rules_*`` modules. ``Finding``, ``RULES`` and ``SEVERITY_ORDER`` are
re-exported here for backward compatibility.
"""
import fnmatch
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Iterable, List, Optional, Set, Tuple, Union

from aeppo import lockfiles, rules_actions, rules_agent, safe_io, rules_autoexec, rules_code, rules_deps, rules_js, rules_opaque, rules_python, rules_secrets, rules_shell, typosquat
from aeppo.findings import RULES, SEVERITY_ORDER, Finding, Rule, make_finding as _finding  # noqa: F401
from aeppo.rules_js import _JS_EXTENSIONS


# Documentation is checked for leaked secrets only; code rules would misfire on prose and snippets.
_DOCUMENT_EXTENSIONS = {".md", ".markdown", ".mdx"}

_SUPPRESSION = re.compile(r"aeppo:\s*ignore(-next-line)?(?:\[([A-Za-z0-9_,\s]+)\])?")

_SOURCE_EXTENSIONS = {".py"} | _JS_EXTENSIONS
# ``.env`` as an extension covers names such as ``production.env``; ``.env`` and ``.env.*`` are
# matched by name in ``_supported``.
_CONFIG_EXTENSIONS = {".yaml", ".yml", ".toml", ".json", ".ini", ".cfg", ".env"}
_MANIFEST_NAMES = {"requirements.txt", "package.json"}
_ENTERED_HIDDEN_DIRECTORIES = {".github", ".vscode", ".devcontainer", ".cargo", ".mvn"} | rules_agent.HIDDEN_DIRECTORIES
# Files read inside the hidden directories above (other than .github).
_HIDDEN_DIRECTORY_KINDS = {"vscode_tasks", "vscode_settings", "devcontainer", "cargo_config", "build_wrapper"}
_IGNORED_DIRECTORIES = {".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "node_modules"}
_DEFAULT_MAX_FILE_SIZE = 1024 * 1024


def _supported(path):
    name = path.name
    return (
        path.suffix.lower() in _SOURCE_EXTENSIONS | _CONFIG_EXTENSIONS | _DOCUMENT_EXTENSIONS | rules_shell.SHELL_EXTENSIONS
        or name in _MANIFEST_NAMES
        or lockfiles.kind(path) == "requirements.txt"
        or name == ".env"
        or name.startswith(".env.")
        or (not path.suffix and rules_shell.is_shell_script(path))
        or rules_autoexec.kind(path) is not None
        or rules_agent.kind(path) is not None
        or rules_code.language(path) is not None
    )


def _binary_format(path):
    """Return the executable format of ``path`` ("ELF", "Mach-O", "PE") from its header, or None."""
    if not rules_opaque.might_be_binary(path):
        return None
    try:
        with open(str(path), "rb") as handle:
            return rules_opaque.executable_format(handle.read(rules_opaque.HEADER_BYTES))
    except OSError:
        return None


def _disguised(path):
    """Return True when ``path`` is named like a font or image but holds text."""
    if path.suffix.lower() not in rules_opaque.DISGUISE_SUFFIXES:
        return False
    try:
        with open(str(path), "rb") as handle:
            return rules_opaque.disguised_text(handle.read(rules_opaque.HEADER_BYTES))
    except OSError:
        return False


def _fingerprint(rule_id, line_text):
    normalized = " ".join(line_text.split())
    return hashlib.sha256("{}\0{}".format(rule_id, normalized).encode("utf-8")).hexdigest()[:16]


def _suppressed_rules(line, next_line):
    """Return the rule IDs a suppression comment on ``line`` covers (``None`` means all)."""
    covered = set()
    for match in _SUPPRESSION.finditer(line):
        if bool(match.group(1)) != next_line:
            continue
        if not match.group(2):
            return None
        covered.update(part.strip().upper() for part in match.group(2).split(",") if part.strip())
    return covered


def _is_suppressed(lines, finding):
    index = finding.line - 1
    candidates = []
    if 0 <= index < len(lines):
        candidates.append(_suppressed_rules(lines[index], next_line=False))
    if 1 <= index <= len(lines):
        candidates.append(_suppressed_rules(lines[index - 1], next_line=True))
    return any(rules is None or finding.rule_id in rules for rules in candidates)


def _finalize(findings, lines, honor_suppressions=True):
    kept = []
    for finding in sorted(findings, key=lambda item: item.line):
        if honor_suppressions and _is_suppressed(lines, finding):
            continue
        text = lines[finding.line - 1] if 0 < finding.line <= len(lines) else ""
        finding.fingerprint = _fingerprint(finding.rule_id, text)
        kept.append(finding)
    return kept


# Cache Directory Tagging (https://bford.info/cachedir/): Cargo's target/, and other tools' caches.
_CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"


def _is_cache_directory(directory):
    try:
        with open(os.path.join(directory, "CACHEDIR.TAG"), "rb") as handle:
            return handle.read(len(_CACHEDIR_SIGNATURE)) == _CACHEDIR_SIGNATURE
    except OSError:
        return False


def ignored_paths(target):
    """Untracked files and folders that git ignores in ``target`` (a git work tree), as relative
    POSIX paths (folders end with ``/``). Empty when ``target`` is not a repository or git fails.

    Only untracked paths are returned: a committed file is scanned even when a .gitignore pattern
    matches it. git runs with every way to start a program from repository config turned off
    (command-line settings override .git/config), so scanning never runs repository code.
    """
    if not os.path.exists(os.path.join(str(target), ".git")):
        return set()
    command = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false",
               "-C", str(target), "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"]
    environment = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False, env=environment)
    except (OSError, subprocess.SubprocessError):
        return set()
    if result.returncode != 0:
        return set()
    return {item for item in result.stdout.decode("utf-8", "surrogateescape").split("\0") if item}


def _candidate_files(target, include_ignored=False, skipped=None):
    """Return supported files in sorted order, pruning hidden and vendor directories before descending.

    Folders tagged with CACHEDIR.TAG (build output such as Cargo's target/) are skipped, and so
    are untracked files git ignores, unless ``include_ignored`` is true.

    Hidden directories entered: ``.github`` (only ``workflows/*.yml|yaml``), ``.vscode`` (only
    ``tasks.json`` and ``settings.json``), ``.devcontainer`` (only ``devcontainer.json`` files),
    ``.cargo`` (only ``config.toml``) and ``.mvn`` (only ``wrapper/maven-wrapper.properties``).
    """
    candidates = []
    ignored = set() if include_ignored else ignored_paths(target)
    root_real = safe_io.real(target)
    # A symbolic link to a file outside the target (~/.ssh/id_rsa) is never read; os.walk already
    # does not descend into linked folders.
    def outside(path):
        if os.path.islink(path) and not safe_io.inside(path, target, root_real):
            if skipped is not None:
                skipped.append(path)
            return True
        return False
    for directory, subdirectories, files in os.walk(target):
        relative = Path(directory).relative_to(target).parts
        prefix = "/".join(relative) + "/" if relative else ""
        if not include_ignored:
            subdirectories[:] = [name for name in subdirectories if prefix + name + "/" not in ignored and not _is_cache_directory(os.path.join(directory, name))]
            files = [name for name in files if prefix + name not in ignored]
        hidden_root = next((part for part in relative if part in _ENTERED_HIDDEN_DIRECTORIES), None)
        if hidden_root == ".github":
            # Workflows, and the instruction files Copilot reads.
            subdirectories[:] = [name for name in ("workflows", "instructions", "prompts") if name in subdirectories] if relative[-1] == ".github" else []
            if relative[-1] == "workflows":
                candidates.extend(Path(directory, name) for name in files if Path(name).suffix.lower() in {".yml", ".yaml"} and Path(directory, name).is_file())
            else:
                candidates.extend(Path(directory, name) for name in files if rules_agent.kind(Path(directory, name)) and Path(directory, name).is_file())
            continue
        if hidden_root in rules_agent.HIDDEN_DIRECTORIES:
            subdirectories[:] = [name for name in subdirectories if not name.startswith(".")]
            candidates.extend(Path(directory, name) for name in files if rules_agent.kind(Path(directory, name)) and Path(directory, name).is_file())
            continue
        if hidden_root:
            # .vscode and .cargo: top level only. .devcontainer: named sub-configs. .mvn: wrapper/.
            subdirectories[:] = [] if hidden_root in {".vscode", ".cargo"} else [name for name in subdirectories if not name.startswith(".")]
            candidates.extend(Path(directory, name) for name in files if (rules_autoexec.kind(Path(directory, name)) in _HIDDEN_DIRECTORY_KINDS or rules_agent.kind(Path(directory, name))) and Path(directory, name).is_file())
            continue
        subdirectories[:] = [name for name in subdirectories if name in _ENTERED_HIDDEN_DIRECTORIES or (not name.startswith(".") and name not in _IGNORED_DIRECTORIES)]
        for name in files:
            path = Path(directory, name)
            if path.is_file() and (_supported(path) or _binary_format(path) or _disguised(path)):
                candidates.append(path)
    return sorted(path for path in candidates if not outside(path))


def scan_path(path: Union[str, Path], excludes: Optional[List[str]] = None, max_file_size: int = _DEFAULT_MAX_FILE_SIZE, errors: Optional[List[str]] = None, honor_suppressions: bool = True, include_ignored: bool = False) -> List[Finding]:
    """Scan supported source files and dependency manifests without executing them.

    When ``errors`` is a list, files that cannot be read are skipped and described there;
    otherwise the first read error is raised. ``honor_suppressions=False`` ignores
    ``aeppo: ignore`` comments, for code whose author is not trusted.
    """
    target = Path(path)
    if max_file_size <= 0:
        raise ValueError("max_file_size must be greater than zero")
    if target.is_file():
        if not _supported(target) and not _binary_format(target) and not _disguised(target):
            raise ValueError("Unsupported file type: {}".format(target.suffix or target.name))
        if target.stat().st_size > max_file_size and not _binary_format(target):
            return []
        return scan_file(target, honor_suppressions)
    if not target.is_dir():
        raise ValueError("Scan target must be an existing file or directory")

    excludes = excludes or []
    findings = []
    skipped = []
    candidates = _candidate_files(target, include_ignored, skipped)
    if errors is not None:
        errors.extend("{}: symbolic link to a file outside the scan target, not read".format(path.relative_to(target).as_posix()) for path in skipped)
    for source in candidates:
        relative_name = source.relative_to(target).as_posix()
        if any(fnmatch.fnmatch(relative_name, pattern) for pattern in excludes):
            continue
        try:
            # Binaries are reported from their header, whatever their size.
            if source.stat().st_size > max_file_size and not _binary_format(source):
                continue
            file_findings = scan_file(source, honor_suppressions)
        except OSError as error:
            if errors is None:
                raise
            errors.append("{}: {}".format(relative_name, error.strerror or error))
            continue
        for item in file_findings:
            item.path = relative_name
            findings.append(item)
    return findings


def _opaque_findings(display_path, items):
    found = []
    for line_number, rule_id, severity, message in items:
        finding = _finding(display_path, line_number, rule_id, message)
        if severity:
            finding.severity = severity
        found.append(finding)
    return found


def _typosquats(file_path, lines):
    """Return [(line, message)] for dependency names that imitate a popular package (DEP008)."""
    if file_path.name == "package.json":
        return typosquat.package_json(lines)
    if file_path.name == "pyproject.toml":
        return typosquat.pyproject(lines)
    if lockfiles.kind(file_path) == "requirements.txt":
        return typosquat.requirements(lines)
    return []


def scan_file(path: Union[str, Path], honor_suppressions: bool = True) -> List[Finding]:
    """Statically scan supported source files and dependency manifests."""
    file_path = Path(path)
    binary = _binary_format(file_path)
    if binary:
        finding = _finding(str(file_path), 1, "BIN001", "Committed {} executable or shared library; its code cannot be reviewed from the repository.".format(binary))
        return _finalize([finding], [], honor_suppressions)
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    display_path = str(file_path)
    suffix = file_path.suffix.lower()
    if _disguised(file_path):
        opaque = rules_opaque.disguise_findings(file_path.name, "\n".join(lines)) + rules_opaque.campaign_findings(lines)
        return _finalize(_opaque_findings(display_path, opaque), lines, honor_suppressions)
    findings = rules_secrets.secret_findings(display_path, lines)
    agent_kind = rules_agent.kind(file_path)
    if agent_kind:
        # Files an AI agent reads or loads when the folder is opened with it.
        for line_number, rule_id, severity, message in rules_agent.scan(agent_kind, lines, file_path):
            finding = _finding(display_path, line_number, rule_id, message)
            if severity:
                finding.severity = severity
            findings.append(finding)
        return _finalize(findings, lines, honor_suppressions)
    if suffix in _DOCUMENT_EXTENSIONS:
        return _finalize(findings, lines, honor_suppressions)
    # Infected projects: any code or config file can carry a campaign's loader.
    findings.extend(_opaque_findings(display_path, rules_opaque.campaign_findings(lines) + rules_opaque.hidden_code_findings(lines)))
    code_language = rules_code.language(file_path)
    is_shell = suffix in rules_shell.SHELL_EXTENSIONS or file_path.name in rules_shell.SHELL_NAMES or (not suffix and bool(lines) and rules_shell.has_shell_shebang(lines[0]))
    if suffix in _SOURCE_EXTENSIONS or code_language or is_shell:
        if suffix in _SOURCE_EXTENSIONS or code_language:
            findings.extend(rules_secrets.bidi_findings(display_path, lines))
        opaque = rules_opaque.blob_findings(lines)
        opaque += rules_opaque.packed_findings(lines, "js" if suffix in _JS_EXTENSIONS else "other", {line for line, *_ in opaque})
        opaque += rules_opaque.homoglyph_findings(lines)
        findings.extend(_opaque_findings(display_path, opaque))
    squats = _typosquats(file_path, lines)
    findings.extend(_finding(display_path, line_number, "DEP008", message) for line_number, message in squats)
    if file_path.name == "requirements.txt":
        findings.extend(rules_deps.scan_requirements(display_path, lines))
    elif file_path.name == "package.json":
        findings.extend(rules_deps.scan_package_json(display_path, "\n".join(lines)))
    elif suffix == ".py":
        findings.extend(rules_python.scan(display_path, lines))
    elif suffix in _JS_EXTENSIONS:
        findings.extend(rules_js.scan(display_path, lines))
    elif rules_autoexec.kind(file_path):
        for line_number, rule_id, severity, message in rules_autoexec.scan(rules_autoexec.kind(file_path), lines, file_path):
            finding = _finding(display_path, line_number, rule_id, message)
            if severity:
                finding.severity = severity
            findings.append(finding)
    elif rules_actions.is_actions_file(file_path):
        for line_number, rule_id, severity in rules_actions.scan(lines):
            finding = _finding(display_path, line_number, rule_id)
            if severity:
                finding.severity = severity
            findings.append(finding)
    elif suffix in rules_shell.SHELL_EXTENSIONS or file_path.name in rules_shell.SHELL_NAMES or (not suffix and lines and rules_shell.has_shell_shebang(lines[0])):
        findings.extend(_finding(display_path, line_number, rule_id) for line_number, rule_id in rules_shell.scan(lines))
    if code_language:
        # build.rs lines already reported as build-script execution are not reported twice.
        build_lines = {finding.line for finding in findings if finding.rule_id in {"BLD001", "BLD002"}}
        for line_number, rule_id, severity, message in rules_code.scan(code_language, "\n".join(lines)):
            if line_number in build_lines:
                continue
            if message is None and rule_id.startswith("SH"):
                message = rules_code.shell_message(RULES[rule_id].message)
            finding = _finding(display_path, line_number, rule_id, message)
            if severity:
                finding.severity = severity
            findings.append(finding)
    return _finalize(findings, lines, honor_suppressions)


def filter_findings(findings: Iterable[Finding], min_severity: str = "low", baseline: Optional[Set[Tuple[str, str, str]]] = None, disabled: Optional[Iterable[str]] = None) -> List[Finding]:
    """Drop findings below ``min_severity``, from ``disabled`` rules, or already in ``baseline``."""
    if min_severity not in SEVERITY_ORDER:
        raise ValueError("min_severity must be one of: {}".format(", ".join(SEVERITY_ORDER)))
    threshold = SEVERITY_ORDER[min_severity]
    known = baseline or set()
    off = {rule_id.upper() for rule_id in disabled or ()}
    unknown = sorted(off - set(RULES))
    if unknown:
        raise ValueError("Unknown rule ID(s) to disable: {}".format(", ".join(unknown)))
    return [
        finding
        for finding in findings
        if SEVERITY_ORDER.get(finding.severity, 1) >= threshold
        and finding.rule_id not in off
        and (finding.path, finding.rule_id, finding.fingerprint) not in known
    ]


def load_baseline(path: Union[str, Path]) -> Set[Tuple[str, str, str]]:
    """Load a baseline written by ``aeppo scan --format json``."""
    entries = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not all(isinstance(entry, dict) and {"path", "rule_id", "fingerprint"} <= entry.keys() for entry in entries):
        raise ValueError("Baseline must be a JSON array written by 'aeppo scan --format json'")
    return {(entry["path"], entry["rule_id"], entry["fingerprint"]) for entry in entries}
