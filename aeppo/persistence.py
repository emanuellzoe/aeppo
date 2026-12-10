"""Places where code is set to start again by itself: launch agents, shell startup files, global git hooks.

Malware that got in once stays by adding itself to one of these. aeppo reads them as data (plists,
unit files, shell and git config text); nothing is loaded, sourced or run.
"""
import configparser
import plistlib
import re
from pathlib import Path

from aeppo import safe_io

MAX_FILE_BYTES = 2 * 1024 * 1024

SHELL_FILES = (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_profile", ".bash_login", ".profile", ".config/fish/config.fish")
GIT_FILES = (".gitconfig", ".config/git/config")

# A download piped into an interpreter, a download evaluated or sourced, or decoded text piped into a shell.
_FETCH = r"(curl|wget|fetch|iwr|Invoke-WebRequest|Invoke-RestMethod)\b"
_DOWNLOAD_AND_RUN = re.compile(
    r"\b" + _FETCH + r"[^|;&]*\|\s*(sudo\s+)?(env\s+)?(ba|z|da|k|fi)?sh\b"
    r"|\b" + _FETCH + r"[^|;&]*\|\s*(sudo\s+)?(python[0-9.]*|perl|ruby|node|osascript|iex|Invoke-Expression)\b"
    r"|\b(eval|source|\.)\s+[\"'(]*\$\(\s*" + _FETCH +
    r"|\b(eval|source|\.)\s+[\"']?`\s*" + _FETCH +
    r"|\b(source|\.)\s+<\(\s*" + _FETCH +
    r"|\bbase64\s+(-d|--decode|-D)\b[^|;&]*\|\s*(ba|z|da)?sh\b"
    r"|do shell script[^\n]*" + _FETCH,
    re.IGNORECASE)
_PASSWORD_COMMANDS = ("sudo", "su", "doas", "passwd", "login", "security")
_ALIAS = re.compile(r"^\s*alias\s+(?:--\s+)?({})\s*=\s*(['\"]?)(.*)\2\s*$".format("|".join(_PASSWORD_COMMANDS)))
_FUNCTION = re.compile(r"^\s*(?:function\s+({0})\b|({0})\s*\(\s*\)\s*\{{?)".format("|".join(_PASSWORD_COMMANDS)))
_PRELOAD = re.compile(r"^\s*(?:export\s+|set\s+-gx\s+)?(DYLD_INSERT_LIBRARIES|LD_PRELOAD)[=\s]")
_NODE_OPTIONS = re.compile(r"^\s*(?:export\s+|set\s+-gx\s+)?NODE_OPTIONS[=\s].*(--require|--import|--loader|--experimental-loader|(?<![\w-])-r\s)")
_BASH_ENV = re.compile(r"^\s*(?:export\s+)?BASH_ENV=")
_TEMP_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/users/shared/", "/var/folders/", "/private/var/folders/", "/dev/shm/")
_PATH_TEMP = re.compile(r"^\s*(?:export\s+)?PATH=[\"']?(/tmp|/private/tmp|/var/tmp|/Users/Shared|/dev/shm)\b")


def _read(path):
    """Text of a regular file (at most 2 MiB); empty for anything else, such as a FIFO."""
    try:
        return safe_io.read_text(path, MAX_FILE_BYTES)
    except OSError:
        return ""


def risky_location(path, home):
    """Why ``path`` is an unusual place for a program that starts by itself, or None."""
    text = str(path)
    lowered = text.lower()
    home = str(home).lower().rstrip("/")
    in_home = lowered.startswith(home + "/")
    if not in_home and any(lowered.startswith(prefix) for prefix in _TEMP_DIRS):
        return "a temporary or shared folder"
    if any(lowered.startswith(home + "/" + folder + "/") for folder in ("downloads", "library/caches")):
        return "the Downloads or Caches folder"
    name = text.rstrip("/").rsplit("/", 1)[-1]
    if name.startswith(".") and len(name) > 1:
        return "a hidden file"
    return None


def command_notes(where, words, home):
    """Notes for a command that starts by itself: [(rule_id, message)]."""
    notes = []
    words = [word for word in words if isinstance(word, str)]
    if not words:
        return notes
    if _DOWNLOAD_AND_RUN.search(" ".join(words)):
        notes.append(("PER001", "{} downloads code and runs it each time it starts.".format(where)))
    for word in words:
        if word.startswith("/"):
            reason = risky_location(word, home)
            if reason:
                notes.append(("PER003", "{} runs {} from {}.".format(where, word.rsplit("/", 1)[-1], reason)))
                break
    return notes


def _describe(words, display):
    return " ".join(display(word) if word.startswith("/") else word for word in words[:4] if isinstance(word, str))


def launch_items(directory, home, display=str):
    """[(name, path, describe, notes)] for the launchd plists in ``directory``."""
    items = []
    for path in sorted(directory.glob("*.plist")):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            data = plistlib.loads(safe_io.read_bytes(path, MAX_FILE_BYTES))
        except (OSError, ValueError, plistlib.InvalidFileException):
            items.append((path.stem, path, "unreadable plist", []))
            continue
        if not isinstance(data, dict):
            continue
        words = data.get("ProgramArguments") if isinstance(data.get("ProgramArguments"), list) else []
        if isinstance(data.get("Program"), str) and (not words or words[0] != data["Program"]):
            words = [data["Program"]] + words[1:]
        name = data.get("Label") if isinstance(data.get("Label"), str) else path.stem
        items.append((name, path, _describe(words, display), command_notes("Launch item " + name, words, home)))
    return items


def systemd_units(directory, home, display=str):
    """[(name, path, describe, notes)] for systemd user units and XDG autostart entries in ``directory``."""
    items = []
    for path in sorted(list(directory.glob("*.service")) + list(directory.glob("*.desktop"))):
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            parser.read_string(_read(path))
        except (OSError, configparser.Error):
            items.append((path.name, path, "unreadable", []))
            continue
        section = "Service" if path.suffix == ".service" else "Desktop Entry"
        command = parser.get(section, "ExecStart" if path.suffix == ".service" else "Exec", fallback="")
        words = command.lstrip("-@+!").split()
        items.append((path.name, path, _describe(words, display), command_notes("Startup entry " + path.name, words, home)))
    return items


def shell_notes(path, name):
    """[(rule_id, message, line)] for one shell startup file."""
    notes = []
    for number, line in enumerate(_read(path).splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        where = "{} line {}".format(name, number)
        if _DOWNLOAD_AND_RUN.search(stripped):
            notes.append(("PER001", "{} downloads code and runs it in every new shell.".format(where), number))
        alias = _ALIAS.match(stripped)
        if alias:
            command, value = alias.group(1), alias.group(3).strip()
            # ``alias sudo='sudo '`` (alias expansion after sudo) and added flags are common and harmless.
            parts = value.split()
            if not parts or parts[0] != command or any(not part.startswith("-") for part in parts[1:]) or re.search(r"[;|&$`<>]", value):
                notes.append(("PER002", "{} replaces `{}` with an alias that runs something else.".format(where, command), number))
        function = _FUNCTION.match(stripped)
        if function:
            notes.append(("PER002", "{} replaces `{}` with a shell function.".format(where, function.group(1) or function.group(2)), number))
        preload = _PRELOAD.match(stripped)
        if preload:
            notes.append(("PER002", "{} sets {}, which loads a library into every program started from the shell.".format(where, preload.group(1)), number))
        if _NODE_OPTIONS.match(stripped):
            notes.append(("PER004", "{} sets NODE_OPTIONS to load a module into every Node.js process.".format(where), number))
        if _BASH_ENV.match(stripped):
            notes.append(("PER004", "{} sets BASH_ENV, a file every bash script runs first.".format(where), number))
        if _PATH_TEMP.match(stripped):
            notes.append(("PER004", "{} puts a temporary or shared folder first on PATH, so programs there shadow real commands.".format(where), number))
    return notes


def git_config(path):
    """{(section, subsection, key): [(value, line)]} from a git config file (simple reader, no includes)."""
    values = {}
    section = subsection = None
    for number, line in enumerate(_read(path).splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        header = re.match(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]', stripped)
        if header:
            section, subsection = header.group(1).lower(), header.group(2)
            if "." in section and subsection is None:
                section, subsection = section.split(".", 1)
            continue
        match = re.match(r"^([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$", stripped)
        if section and match:
            value = (match.group(2) or "").strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            values.setdefault((section, subsection, match.group(1).lower()), []).append((value, number))
    return values


_GIT_COMMANDS = (("core", None, "fsmonitor"), ("core", None, "pager"), ("core", None, "editor"), ("core", None, "sshcommand"), ("diff", None, "external"), ("sequence", None, "editor"))


def git_notes(path, name, home):
    """[(rule_id, message, line)] for a global git config, including the hooks its core.hooksPath points to."""
    notes = []
    config = git_config(path)
    for key in _GIT_COMMANDS:
        for value, number in config.get(key, []):
            if _DOWNLOAD_AND_RUN.search(value):
                notes.append(("PER001", "{} line {}: {} downloads code and runs it during git commands.".format(name, number, ".".join(part for part in key if part)), number))
    for value, number in config.get(("core", None, "fsmonitor"), []):
        if value and value.lower() not in {"true", "false", "yes", "no", "on", "off", "1", "0"}:
            notes.append(("PER005", "{} line {}: core.fsmonitor runs `{}` in every repository on most git commands.".format(name, number, value.split()[0]), number))
    for value, number in config.get(("core", None, "hookspath"), []):
        if not value:
            continue
        hooks = Path(value.replace("~", str(home), 1) if value.startswith("~") else value)
        notes.append(("PER005", "{} line {}: core.hooksPath runs the hooks in {} in every repository.".format(name, number, value), number))
        try:
            scripts = sorted(item for item in hooks.iterdir() if item.is_file() and not item.name.endswith(".sample"))
        except OSError:
            continue
        for script in scripts:
            try:
                if _DOWNLOAD_AND_RUN.search(_read(script)):
                    notes.append(("PER001", "Global git hook {} downloads code and runs it.".format(script.name), number))
            except OSError:
                continue
    return notes
