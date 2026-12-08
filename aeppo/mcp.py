"""MCP servers configured for AI agents and editors, read from their config files.

An MCP server is a program the agent starts with the user's full access, often through a package
runner (``npx -y some-server``) that downloads the newest release on every start. aeppo reads the
config files as data: no server is started and no runner is called. Values of environment
variables and headers are never reported, only the names of the ones that look like secrets.
"""
import json
import os
import re
from collections import namedtuple
from pathlib import Path

from aeppo import lockfiles

MAX_CONFIG_BYTES = 32 * 1024 * 1024

# (agent, path under the home folder). Each file may hold "mcpServers" (most agents) or "servers" (VS Code).
USER_CONFIGS = (
    ("Claude Code", ".claude.json"),
    ("Claude Desktop", "Library/Application Support/Claude/claude_desktop_config.json"),
    ("Claude Desktop", ".config/Claude/claude_desktop_config.json"),
    ("Cursor", ".cursor/mcp.json"),
    ("Windsurf", ".codeium/windsurf/mcp_config.json"),
    ("VS Code", "Library/Application Support/Code/User/mcp.json"),
    ("VS Code", ".config/Code/User/mcp.json"),
    ("Gemini CLI", ".gemini/settings.json"),
    ("Kiro", ".kiro/settings/mcp.json"),
    ("Codex", ".codex/config.toml"),
)
# Files a project can carry; agents offer to start these servers when the folder is opened.
PROJECT_CONFIGS = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".kiro/settings/mcp.json", ".codex/config.toml")

Server = namedtuple("Server", "name config")


def user_configs(home, env):
    """[(agent, path)] for the MCP config files that exist in the home folder."""
    found = []
    candidates = [(agent, home / relative) for agent, relative in USER_CONFIGS]
    if env.get("APPDATA"):
        candidates.append(("Claude Desktop", Path(env["APPDATA"]) / "Claude" / "claude_desktop_config.json"))
    if env.get("CODEX_HOME"):
        candidates.append(("Codex", Path(env["CODEX_HOME"]) / "config.toml"))
    for agent, path in candidates:
        if path.is_file() and path not in [item for _agent, item in found]:
            found.append((agent, path))
    return found


def project_configs(directory):
    """MCP config files in ``directory`` (a project), as [path]."""
    return [directory / relative for relative in PROJECT_CONFIGS if (directory / relative).is_file()]


def _strip_jsonc(text):
    """Remove // and /* */ comments and trailing commas (VS Code's JSON with comments)."""
    out = []
    index, length, in_string = 0, len(text), False
    while index < length:
        char = text[index]
        if in_string:
            out.append(char)
            if char == "\\" and index + 1 < length:
                out.append(text[index + 1])
                index += 1
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
            out.append(char)
        elif text.startswith("//", index):
            end = text.find("\n", index)
            index = length if end < 0 else end
            continue
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = length if end < 0 else end + 2
            continue
        else:
            out.append(char)
        index += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


_TOML_TABLE = re.compile(r"^\[\s*mcp_servers\.(\"[^\"]+\"|'[^']+'|[A-Za-z0-9_-]+)(?:\.(env|http_headers|env_http_headers))?\s*\]\s*$")
_TOML_KEY = re.compile(r"^(\"[^\"]+\"|[A-Za-z0-9_-]+)\s*=\s*(.*)$")
_TOML_STRING = re.compile(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'")


def _toml_value(raw):
    raw = raw.strip()
    if raw.startswith("["):
        return [double if double or not single else single for double, single in _TOML_STRING.findall(raw)]
    if raw.startswith("{"):
        table = {}
        for key, value in re.findall(r"(\"[^\"]+\"|[A-Za-z0-9_-]+)\s*=\s*(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^,}]+)", raw):
            table[key.strip("\"")] = _toml_value(value)
        return table
    match = _TOML_STRING.match(raw)
    if match:
        return match.group(1) if match.group(1) is not None else match.group(2)
    return raw


def _codex_servers(text):
    """The ``[mcp_servers.NAME]`` tables of a Codex config.toml (strings, string arrays, inline tables)."""
    servers = {}
    current = None
    pending = ""
    for line in text.splitlines():
        stripped = line.strip()
        if pending:
            pending += " " + stripped
            if pending.count("[") <= pending.count("]") and pending.count("{") <= pending.count("}"):
                key, value = pending.split("=", 1)
                current[key.strip().strip("\"")] = _toml_value(value)
                pending = ""
            continue
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            match = _TOML_TABLE.match(stripped)
            if not match:
                current = None
                continue
            server = servers.setdefault(match.group(1).strip("\"'"), {})
            current = server.setdefault(match.group(2), {}) if match.group(2) else server
            continue
        match = _TOML_KEY.match(stripped)
        if current is None or not match:
            continue
        value = match.group(2)
        if value.count("[") > value.count("]") or value.count("{") > value.count("}"):
            pending = stripped
            continue
        current[match.group(1).strip("\"")] = _toml_value(value)
    return servers


def read_servers(path, display=str):
    """[Server] configured in one file. Raises OSError when it cannot be read."""
    if path.stat().st_size > MAX_CONFIG_BYTES:
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".toml":
        return [Server(name, config) for name, config in sorted(_codex_servers(text).items())]
    try:
        data = json.loads(text)
    except ValueError:
        try:
            data = json.loads(_strip_jsonc(text))
        except ValueError:
            return []
    if not isinstance(data, dict):
        return []
    servers = []
    for key in ("mcpServers", "servers"):
        table = data.get(key)
        if isinstance(table, dict):
            servers += [Server(name, config) for name, config in sorted(table.items()) if isinstance(config, dict)]
    # Claude Code keeps per-project servers in ~/.claude.json under "projects".
    projects = data.get("projects") if path.name == ".claude.json" else None
    if isinstance(projects, dict):
        for project, settings in sorted(projects.items()):
            table = settings.get("mcpServers") if isinstance(settings, dict) else None
            if isinstance(table, dict):
                servers += [Server("{} (for {})".format(name, display(project)), config) for name, config in sorted(table.items()) if isinstance(config, dict)]
    return servers


_NPM_RUNNERS = {"npx", "bunx", "pnpx"}
_DLX = {"pnpm": "dlx", "yarn": "dlx", "bun": "x"}
_VALUE_FLAGS = {"-p", "--package", "--from", "--with", "--python", "--index", "--index-url", "--extra-index-url", "-c", "--call", "--registry", "--cache", "--spec", "--pip-args"}


def _base(command):
    name = re.split(r"[\\/]", command)[-1].lower()
    return re.sub(r"\.(cmd|exe|bat)$", "", name)


def _spec(args, package_flags):
    """The package a runner runs: the value of a --package/--from flag, else the first positional argument."""
    index = 0
    positional = None
    while index < len(args):
        arg = args[index]
        if not isinstance(arg, str):
            return None
        if arg == "--":
            index += 1
            positional = args[index] if index < len(args) and isinstance(args[index], str) else None
            break
        flag, _, inline = arg.partition("=")
        if flag in package_flags:
            return inline or (args[index + 1] if index + 1 < len(args) and isinstance(args[index + 1], str) else None)
        if arg.startswith("-"):
            index += 2 if flag in _VALUE_FLAGS and not inline else 1
            continue
        positional = arg
        break
    return positional


def runner_package(command, args):
    """(ecosystem, spec) when the server is started by a package runner, else None."""
    if not isinstance(command, str) or not isinstance(args, list):
        return None
    base = _base(command)
    if base in _NPM_RUNNERS:
        return "npm", _spec(args, {"-p", "--package"})
    if base in _DLX and args[:1] == [_DLX[base]]:
        return "npm", _spec(args[1:], {"-p", "--package"})
    if base == "npm" and args[:1] == ["exec"]:
        return "npm", _spec(args[1:], {"-p", "--package"})
    if base == "uvx":
        return "PyPI", _spec(args, {"--from"})
    if base == "uv" and args[:2] == ["tool", "run"]:
        return "PyPI", _spec(args[2:], {"--from"})
    if base == "pipx" and args[:1] == ["run"]:
        return "PyPI", _spec(args[1:], {"--spec"})
    return None


def parse_spec(ecosystem, spec):
    """(name, version or None, kind) where kind is 'registry', 'remote' (git or URL) or 'local'."""
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"^[A-Za-z]:[\\/]", spec):
        return spec, None, "local"
    if re.match(r"^(git\+|git:|https?:|github:|gitlab:|bitbucket:)", spec) or (ecosystem == "npm" and "/" in spec and not spec.startswith("@")):
        return spec, None, "remote"
    if ecosystem == "npm":
        at = spec.find("@", 1)
        name, version = (spec, None) if at < 0 else (spec[:at], spec[at + 1:])
    else:
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(==|@)\s*(\S+))?", spec)
        if not match:
            return spec, None, "registry"
        name, version = match.group(1), match.group(3)
        if match.group(2) is None and re.search(r"[<>=!~]", spec):
            version = spec  # a range
        name = re.sub(r"[-_.]+", "-", name).lower()
    return name, version, "registry"


_SECRET_NAME = re.compile(r"(?i)(token|secret|passw(or)?d|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|bearer|cookie|session)")
_REFERENCE = re.compile(r"^\s*(\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{env:[^}]*\}|\$\{input:[^}]*\})\s*$")
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}
_DOWNLOAD_AND_RUN = re.compile(r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(curl|wget)\b.*&&\s*(ba|z)?sh\b", re.IGNORECASE)


def _secret_keys(config):
    keys = []
    for field in ("env", "headers", "http_headers"):
        table = config.get(field)
        if not isinstance(table, dict):
            continue
        for key, value in table.items():
            if not isinstance(value, str) or not value.strip() or _REFERENCE.match(value):
                continue
            if _SECRET_NAME.search(key) or (field != "env" and value.lower().startswith(("bearer ", "basic "))):
                keys.append(key)
    return sorted(set(keys))


def analyze(server, display=str):
    """(packages, notes, version, describe) for one server.

    ``packages`` are pinned registry packages to look up, ``notes`` are [(rule_id, message)],
    ``describe`` is a short form of how the server is started (paths under home as ~).
    """
    config = server.config
    command, args = config.get("command"), config.get("args") or []
    if isinstance(args, str):
        args = args.split()
    notes = []
    packages = []
    version = ""
    found = runner_package(command, args)
    if found and found[1]:
        ecosystem, spec = found
        name, pinned, kind = parse_spec(ecosystem, spec)
        runner = " ".join([_base(command)] + [arg for arg in args if isinstance(arg, str)][:4])
        if kind == "registry" and pinned and lockfiles._EXACT_VERSION.match(pinned):
            packages.append(lockfiles.Package(ecosystem, name, pinned.lstrip("v") if ecosystem == "PyPI" else pinned, 1))
            version = pinned
        elif kind == "registry":
            notes.append(("MCP001", "MCP server {} runs `{}` without a fixed version: each start can download and run a newer release of {}.".format(server.name, runner, name)))
        elif kind == "remote":
            notes.append(("MCP001", "MCP server {} runs `{}` from a git repository or URL that can change between starts.".format(server.name, runner)))
    url = next((config.get(key) for key in ("url", "serverUrl", "httpUrl") if isinstance(config.get(key), str)), None)
    if url:
        match = re.match(r"^http://([^/:?#]+|\[[^\]]+\])", url.strip(), re.IGNORECASE)
        if match and match.group(1).lower() not in _LOCAL_HOSTS:
            notes.append(("MCP002", "MCP server {} connects to {} over plain http.".format(server.name, match.group(1))))
    secrets = _secret_keys(config)
    if secrets:
        notes.append(("MCP003", "MCP server {} has secret-looking value(s) written in its config: {} (values not shown).".format(server.name, ", ".join(secrets))))
    if isinstance(command, str) and _base(command) in {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"}:
        script = " ".join(arg for arg in args if isinstance(arg, str))
        if _DOWNLOAD_AND_RUN.search(script):
            notes.append(("MCP004", "MCP server {} downloads a script and runs it with a shell every time it starts.".format(server.name)))
    if found:
        describe = " ".join([_base(command)] + [arg for arg in args if isinstance(arg, str)][:4])
    elif isinstance(command, str):
        describe = display(command)
    else:
        describe = url or ""
    return packages, notes, version, describe
