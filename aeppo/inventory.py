"""aeppo inventory: what is installed on this machine, checked against OSV.dev.

Only metadata files are read: package.json and npm's hidden lockfile, pnpm-lock.yaml, Python
``*.dist-info/METADATA``, cargo's ``.crates2.json``, Homebrew's ``INSTALL_RECEIPT.json``, editor
``extensions.json``, the MCP server configs of AI agents, and the places where programs are set to
start by themselves (launch agents, systemd user units, shell startup files, global git config).
npm's own entry files (lib/cli.js, bin/npm-cli.js) are read as text to spot an appended loader, and
the process table (/proc, or /bin/ps on macOS) is read for loaders running inline code.
Credential files are checked for what they hold (kind and count), never for the values. No installed tool is ever run, because
running a tool is exactly what a compromised one wants.
"""
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from collections import namedtuple
from pathlib import Path

from aeppo import credentials, lockfiles, mcp, osv, persistence, processes, rules_opaque, rules_vulns, safe_io
from aeppo.findings import SEVERITY_ORDER, make_finding

Source = namedtuple("Source", "kind label root")
# One installed tool (an npm global package, a pipx app, an editor extension) and its packages.
Tool = namedtuple("Tool", "source name version location packages extra")

MARKETPLACE_CONTROL_URL = "https://main.vscode-cdn.net/extensions/marketplace.json"
_MAX_METADATA_BYTES = 256 * 1024
_EDITORS = ((".vscode", "VS Code"), (".vscode-insiders", "VS Code Insiders"), (".vscode-oss", "VSCodium"), (".cursor", "Cursor"), (".windsurf", "Windsurf"), (".kiro", "Kiro"))
_KINDS = {"npm": "npm global", "pnpm": "pnpm global", "pipx": "pipx", "cargo": "cargo install", "brew": "Homebrew", "cask": "Homebrew cask", "extensions": "editor extensions", "mcp": "MCP servers", "startup": "startup items", "shell": "shell startup file", "git": "git config", "credentials": "credentials", "envfiles": "env file", "projects": "project", "processes": "running process"}
# Sources that hold no packages, and the word used to count what they hold.
_NO_PACKAGES = {"extensions", "brew", "cask", "mcp", "startup", "shell", "git", "credentials", "envfiles", "processes"}
_COUNT_WORD = {"mcp": "configured", "startup": "found", "shell": "read", "git": "read", "credentials": "found", "envfiles": "with secrets", "projects": "with lockfiles", "processes": "suspicious"}
_HOMEBREW_ROOTS = ("/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew")


def _existing(paths):
    seen = []
    for path in paths:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if path.is_dir() and resolved not in [item.resolve() for item in seen]:
            seen.append(path)
    return seen


def discover(home=None, env=None, system_paths=True):
    """Return the Sources that exist on this machine, from well-known paths and environment variables.

    ``system_paths=False`` leaves out prefixes outside the home directory (Homebrew, /usr).
    """
    home = Path(home) if home else Path.home()
    env = os.environ if env is None else env
    sources = []

    npm = []
    if env.get("NPM_CONFIG_PREFIX"):
        prefix = Path(env["NPM_CONFIG_PREFIX"])
        npm += [prefix / "lib" / "node_modules", prefix / "node_modules"]
    if system_paths:
        npm += [Path("/opt/homebrew/lib/node_modules"), Path("/usr/local/lib/node_modules"), Path("/usr/lib/node_modules")]
    npm.append(home / ".npm-global" / "lib" / "node_modules")
    for pattern in (".nvm/versions/node/*/lib/node_modules", ".volta/tools/image/node/*/lib/node_modules",
                    "Library/Application Support/fnm/node-versions/*/installation/lib/node_modules",
                    ".local/share/fnm/node-versions/*/installation/lib/node_modules"):
        npm += sorted(home.glob(pattern))
    if env.get("APPDATA"):
        npm.append(Path(env["APPDATA"]) / "npm" / "node_modules")
    sources += [Source("npm", "npm global", root) for root in _existing(npm)]

    pnpm = [Path(env["PNPM_HOME"]) / "global"] if env.get("PNPM_HOME") else []
    pnpm += [home / "Library" / "pnpm" / "global", home / ".local" / "share" / "pnpm" / "global"]
    if env.get("LOCALAPPDATA"):
        pnpm.append(Path(env["LOCALAPPDATA"]) / "pnpm" / "global")
    sources += [Source("pnpm", "pnpm global", root) for root in _existing(pnpm)]

    pipx = [Path(env["PIPX_HOME"]) / "venvs"] if env.get("PIPX_HOME") else []
    pipx += [home / ".local" / "pipx" / "venvs", home / ".local" / "share" / "pipx" / "venvs", home / "Library" / "Application Support" / "pipx" / "venvs", home / "pipx" / "venvs"]
    sources += [Source("pipx", "pipx", root) for root in _existing(pipx)]

    cargo = [Path(env["CARGO_HOME"])] if env.get("CARGO_HOME") else []
    cargo.append(home / ".cargo")
    sources += [Source("cargo", "cargo install", root) for root in _existing(cargo) if (root / ".crates2.json").is_file()]

    brew = [Path(env["HOMEBREW_PREFIX"])] if env.get("HOMEBREW_PREFIX") else []
    if system_paths:
        brew += [Path(root) for root in _HOMEBREW_ROOTS]
    brew = _existing(brew)
    sources += [Source("brew", "Homebrew formulae", root) for root in _existing([prefix / "Cellar" for prefix in brew])]
    sources += [Source("cask", "Homebrew casks", root) for root in _existing([prefix / "Caskroom" for prefix in brew])]

    for directory, label in _EDITORS:
        sources += [Source("extensions", label + " extensions", root) for root in _existing([home / directory / "extensions"])]
    sources += [Source("mcp", agent + " MCP servers", path) for agent, path in mcp.user_configs(home, env)]

    startup = [("LaunchAgents", home / "Library" / "LaunchAgents"), ("systemd user units", Path(env.get("XDG_CONFIG_HOME") or home / ".config") / "systemd" / "user"),
               ("autostart entries", Path(env.get("XDG_CONFIG_HOME") or home / ".config") / "autostart")]
    if system_paths:
        startup += [("LaunchAgents (all users)", Path("/Library/LaunchAgents")), ("LaunchDaemons", Path("/Library/LaunchDaemons"))]
    sources += [Source("startup", label, root) for label, root in startup if root.is_dir()]
    shell_roots = [home] + ([Path(env["ZDOTDIR"])] if env.get("ZDOTDIR") and Path(env["ZDOTDIR"]) != home else [])
    sources += [Source("shell", "shell startup files", root) for root in shell_roots if any((root / name).is_file() for name in persistence.SHELL_FILES)]
    if any((home / name).is_file() for name in persistence.GIT_FILES):
        sources.append(Source("git", "global git config", home))
    if credentials.present(home, env):
        sources.append(Source("credentials", "credentials on disk", home))
    if system_paths and processes.supported():
        # Live state, not files: left out with system_paths=False like other machine-wide places.
        sources.append(Source("processes", "running processes", Path("/")))
    return sources


def _read_json(path):
    try:
        if path.stat().st_size > rules_vulns.MAX_LOCKFILE_SIZE:
            return None
        return json.loads(safe_io.read_text(path, rules_vulns.MAX_LOCKFILE_SIZE))
    except (OSError, ValueError):
        return None


_MAX_NESTED_PACKAGES = 20000


def _nested_npm_packages(package_dir):
    """Read package.json of every package installed under ``package_dir/node_modules``, at any depth.

    Global installs have no lockfile, so the installed tree is the record. Symlinked folders are
    followed once (loops are cut by their resolved path) and the walk stops at a fixed count.
    """
    packages = []
    seen = set()
    pending = [package_dir / "node_modules"]
    while pending and len(packages) < _MAX_NESTED_PACKAGES:
        modules = pending.pop()
        try:
            resolved = modules.resolve()
            if resolved in seen or not modules.is_dir():
                continue
            seen.add(resolved)
            children = sorted(modules.iterdir())
        except OSError:
            continue
        for child in children:
            name = child.name
            if name.startswith("."):
                continue
            candidates = sorted(child.iterdir()) if name.startswith("@") and child.is_dir() else [child]
            for directory in candidates:
                data = _read_json(directory / "package.json")
                if isinstance(data, dict) and isinstance(data.get("name"), str) and isinstance(data.get("version"), str) and lockfiles._EXACT_VERSION.match(data["version"]):
                    packages.append(lockfiles.Package("npm", data["name"], data["version"], 1))
                pending.append(directory / "node_modules")
    return packages


def _npm_tools(root):
    tools = []
    for manifest in sorted(list(root.glob("*/package.json")) + list(root.glob("@*/*/package.json"))):
        data = _read_json(manifest)
        if not isinstance(data, dict) or not isinstance(data.get("name"), str) or not isinstance(data.get("version"), str):
            continue
        packages = [lockfiles.Package("npm", data["name"], data["version"], 1)] + _nested_npm_packages(manifest.parent)
        extra = {"notes": npm_tamper_notes(manifest.parent)} if data["name"] == "npm" else {}
        tools.append(Tool("npm", data["name"], data["version"], manifest.parent, packages, extra))
    return tools


# npm's entry points are a few lines that load the rest: bin/npm-cli.js is two lines, lib/cli.js a
# few hundred bytes in npm 9+ and a few kilobytes before. The PolinRider campaign appends tens of
# kilobytes of obfuscated loader to lib/cli.js so it runs again on every npm command.
_NPM_ENTRY_FILES = ("lib/cli.js", "bin/npm-cli.js", "bin/npx-cli.js")
_NPM_ENTRY_MAX_BYTES = 32 * 1024
_NPM_ENTRY_MAX_LINE = 1000


def npm_tamper_notes(package_dir):
    """Return NPM001 notes for npm entry files that are too large, packed, padded or marked."""
    notes = []
    for relative in _NPM_ENTRY_FILES:
        path = package_dir / relative
        try:
            size = path.stat().st_size
            text = safe_io.read_text(path, 4 * 1024 * 1024)
        except (OSError, ValueError):
            continue
        lines = text.splitlines()
        reasons = []
        if size > _NPM_ENTRY_MAX_BYTES:
            reasons.append("is {} KB where npm ships a few".format(size // 1024))
        if any(len(line) > _NPM_ENTRY_MAX_LINE for line in lines):
            reasons.append("has a line of packed code")
        if rules_opaque.hidden_code_findings(lines):
            reasons.append("has code hidden after a long run of spaces")
        if rules_opaque.campaign_findings(lines):
            reasons.append("carries a PolinRider malware marker")
        if reasons:
            notes.append(("NPM001", "npm's {} {}; malware appends its loader here to run on every npm command.".format(relative, " and ".join(reasons)), 1))
    return notes


def _pnpm_tools(root):
    tools = []
    seen = set()
    lockfiles_found = list(root.glob("*/pnpm-lock.yaml")) + list(root.glob("*/*/pnpm-lock.yaml"))
    # pnpm 11 links each install folder from a second, hash-named folder: read each folder once,
    # preferring the real folder over the link to it.
    for lockfile in sorted(lockfiles_found, key=lambda path: (path.parent.is_symlink(), str(path))):
        try:
            resolved = lockfile.parent.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            packages = lockfiles.parse("pnpm-lock.yaml", safe_io.read_text(lockfile, rules_vulns.MAX_LOCKFILE_SIZE))
        except OSError:
            continue
        manifest = _read_json(lockfile.parent / "package.json") or {}
        names = sorted((manifest.get("dependencies") or {}).keys()) if isinstance(manifest.get("dependencies"), dict) else []
        # pnpm keeps one folder (and lockfile) per global install; it can hold several packages.
        name = ", ".join(names) or lockfile.parent.name
        version = next((package.version for package in packages if names and package.name == names[0]), "")
        tools.append(Tool("pnpm", name, version, lockfile.parent, packages, {}))
    return tools


_METADATA_FIELD = re.compile(r"^(Name|Version):\s*(.+?)\s*$", re.MULTILINE)


def _dist_info(directory):
    try:
        text = safe_io.read_text(directory / "METADATA", _MAX_METADATA_BYTES)
    except OSError:
        return None
    # METADATA uses an RFC-style header: CRLF and LF both end at a blank line.
    # The body may itself contain Name/Version-looking lines; never parse those.
    header = text.replace("\r\n", "\n").split("\n\n", 1)[0]
    fields = dict(_METADATA_FIELD.findall(header))
    if "Name" in fields and "Version" in fields:
        return re.sub(r"[-_.]+", "-", fields["Name"]).lower(), fields["Version"]
    return None


def _pipx_tools(root):
    tools = []
    for venv in sorted(path for path in root.iterdir() if path.is_dir()):
        packages = []
        for directory in sorted(list(venv.glob("lib/python*/site-packages/*.dist-info")) + list(venv.glob("Lib/site-packages/*.dist-info"))):
            found = _dist_info(directory)
            if found:
                packages.append(lockfiles.Package("PyPI", found[0], found[1], 1))
        main = re.sub(r"[-_.]+", "-", venv.name).lower()
        version = next((package.version for package in packages if package.name == main), "")
        tools.append(Tool("pipx", venv.name, version, venv, packages, {}))
    return tools


# "ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)"
_CARGO_INSTALL = re.compile(r"^(\S+) (\S+) \((\w+)\+([^)]*)\)$")
_CRATES_IO = {"https://github.com/rust-lang/crates.io-index", "https://index.crates.io/"}


def _cargo_tools(root):
    """Crates installed with ``cargo install``, from cargo's own record (``.crates2.json``).

    Only crates.io releases are looked up; git and path installs are listed with their source.
    cargo keeps no lockfile of an install, so dependencies cannot be checked.
    """
    data = _read_json(root / ".crates2.json")
    installs = data.get("installs") if isinstance(data, dict) else None
    tools = []
    for key in sorted(installs or {}):
        match = _CARGO_INSTALL.match(key)
        if not match:
            continue
        name, version, kind, location = match.groups()
        from_registry = kind in {"registry", "sparse"} and (location in _CRATES_IO or location.rstrip("/") + "/" in _CRATES_IO)
        packages = [lockfiles.Package("crates.io", name, version, 1)] if from_registry else []
        tools.append(Tool("cargo", name, version, root / "bin", packages, {"source": None if from_registry else "{}+{}".format(kind, location)}))
    return tools


def _official_tap(tap):
    return isinstance(tap, str) and tap.lower().startswith("homebrew/")


def _brew_tools(root):
    """Formulae in Homebrew's Cellar, from the ``INSTALL_RECEIPT.json`` of each installed version.

    OSV.dev has no Homebrew ecosystem, so formulae are listed, not looked up. The receipt names the
    tap a formula came from; ``brew`` itself is never run.
    """
    tools = []
    for formula in sorted(path for path in root.iterdir() if path.is_dir() and not path.name.startswith(".")):
        installed = []
        for version in (path for path in formula.iterdir() if path.is_dir() and not path.name.startswith(".")):
            receipt = _read_json(version / "INSTALL_RECEIPT.json")
            receipt = receipt if isinstance(receipt, dict) else {}
            when = receipt.get("time") if isinstance(receipt.get("time"), (int, float)) else 0
            installed.append((when, version.name, version, receipt))
        if not installed:
            continue
        # Old versions stay in the Cellar until ``brew cleanup``; the newest install is the one in use.
        _when, version, location, receipt = max(installed, key=lambda item: (item[0], item[1]))
        source = receipt.get("source") if isinstance(receipt.get("source"), dict) else {}
        tools.append(Tool("brew", formula.name, version, location, [], {"tap": source.get("tap"), "receipt": bool(receipt), "on_request": receipt.get("installed_on_request")}))
    return tools


def _cask_tools(root):
    """Apps installed with ``brew install --cask``, from ``Caskroom/<cask>/.metadata/INSTALL_RECEIPT.json``."""
    tools = []
    for cask in sorted(path for path in root.iterdir() if path.is_dir() and not path.name.startswith(".")):
        receipt = _read_json(cask / ".metadata" / "INSTALL_RECEIPT.json")
        receipt = receipt if isinstance(receipt, dict) else {}
        source = receipt.get("source") if isinstance(receipt.get("source"), dict) else {}
        versions = sorted(path.name for path in cask.iterdir() if path.is_dir() and not path.name.startswith("."))
        version = source.get("version") if isinstance(source.get("version"), str) else (versions[-1] if versions else "")
        tools.append(Tool("cask", cask.name, version, cask, [], {"tap": source.get("tap"), "receipt": bool(receipt), "on_request": receipt.get("installed_on_request")}))
    return tools


def _project_tools(root):
    """One tool per project folder under ``root`` (or ``root`` itself when it has a lockfile at its top).

    Packages come from every lockfile in the project, read as text; nothing is installed or run.
    """
    def lockfile_packages(directory):
        packages = []
        for path, _display, kind in rules_vulns.lockfile_paths(directory):
            try:
                if path.stat().st_size <= rules_vulns.MAX_LOCKFILE_SIZE:
                    packages += lockfiles.parse(kind, safe_io.read_text(path, rules_vulns.MAX_LOCKFILE_SIZE))
            except OSError:
                continue
        return packages

    if any(lockfiles.kind(path) for path in root.iterdir() if path.is_file()):
        return [Tool("projects", root.name, "", root, lockfile_packages(root), {})]
    tools = []
    for project in sorted(path for path in root.iterdir() if path.is_dir() and not path.name.startswith(".")):
        packages = lockfile_packages(project)
        if packages:
            tools.append(Tool("projects", project.name, "", project, packages, {}))
    return tools


def _extension_tools(root):
    obsolete = _read_json(root / ".obsolete")
    obsolete = set(obsolete) if isinstance(obsolete, dict) else set()
    listed = _read_json(root / "extensions.json")
    tools = []
    if isinstance(listed, list):
        for entry in listed:
            if not isinstance(entry, dict):
                continue
            identifier = (entry.get("identifier") or {}).get("id") if isinstance(entry.get("identifier"), dict) else None
            folder = entry.get("relativeLocation") or ""
            if not isinstance(identifier, str) or folder in obsolete:
                continue
            metadata = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
            tools.append(Tool("extensions", identifier.lower(), str(entry.get("version") or ""), root / folder, [], {"source": metadata.get("source")}))
        return tools
    for manifest in sorted(root.glob("*/package.json")):
        if manifest.parent.name in obsolete:
            continue
        data = _read_json(manifest)
        if isinstance(data, dict) and isinstance(data.get("publisher"), str) and isinstance(data.get("name"), str):
            tools.append(Tool("extensions", "{}.{}".format(data["publisher"], data["name"]).lower(), str(data.get("version") or ""), manifest.parent, [], {"source": None}))
    return tools


_READERS = {"npm": _npm_tools, "pnpm": _pnpm_tools, "pipx": _pipx_tools, "cargo": _cargo_tools, "brew": _brew_tools, "cask": _cask_tools, "extensions": _extension_tools, "projects": _project_tools}


def _mcp_tools(root, home=None):
    tools = []
    for server in mcp.read_servers(root, lambda path: display(path, home)):
        packages, notes, version, describe = mcp.analyze(server, lambda path: display(path, home))
        tools.append(Tool("mcp", server.name, version, root, packages, {"notes": notes, "runs": describe}))
    return tools


def _startup_tools(root, home=None):
    home = Path(home) if home else Path.home()
    show = lambda path: display(path, home)  # noqa: E731
    items = persistence.launch_items(root, home, show) + persistence.systemd_units(root, home, show)
    return [Tool("startup", name, "", path, [], {"notes": notes, "runs": describe}) for name, path, describe, notes in items]


def _shell_tools(root, home=None):
    tools = []
    for name in persistence.SHELL_FILES:
        path = root / name
        if path.is_file():
            tools.append(Tool("shell", name, "", path, [], {"notes": persistence.shell_notes(path, name)}))
    return tools


def _git_tools(root, home=None):
    home = Path(home) if home else Path.home()
    tools = []
    for name in persistence.GIT_FILES:
        path = root / name
        if path.is_file():
            tools.append(Tool("git", name, "", path, [], {"notes": persistence.git_notes(path, name, home)}))
    return tools


def _credential_tools(root, home=None, env=None):
    show = lambda path: display(path, home)  # noqa: E731
    return [Tool("credentials", item.name, "", item.path, [], {"notes": item.notes}) for item in credentials.scan(root, os.environ if env is None else env, show)]


def _envfile_tools(root, home=None):
    show = lambda path: display(path, home)  # noqa: E731
    return [Tool("envfiles", item.name, "", item.path, [], {"notes": item.notes}) for item in credentials.env_files(root, show)]


def _process_tools(root, home=None):
    tools = []
    for process, name, severity, message in processes.findings(processes.running()):
        tools.append(Tool("processes", name, "", Path(process.argv[0]), [], {"notes": [("PROC001", message, 1, severity)]}))
    return tools


_HOME_READERS = {"processes": _process_tools, "mcp": _mcp_tools, "startup": _startup_tools, "shell": _shell_tools, "git": _git_tools, "credentials": _credential_tools, "envfiles": _envfile_tools}


def collect(sources, errors=None, home=None, env=None):
    """Return [(Source, [Tool])] for every source."""
    inventory = []
    for source in sources:
        try:
            if source.kind == "credentials":
                tools = _credential_tools(source.root, home, env)
            elif source.kind in _HOME_READERS:
                tools = _HOME_READERS[source.kind](source.root, home)
            else:
                tools = _READERS[source.kind](source.root)
        except OSError as error:
            if errors is not None:
                errors.append("{}: {}".format(display(source.root), error.strerror or error))
            tools = []
        inventory.append((source, tools))
    return inventory


def display(path, home=None):
    """Show paths under the home directory as ``~/...`` so a shared report does not carry the user name."""
    home = str(Path(home) if home else Path.home())
    text = str(path)
    return "~" + text[len(home):] if text == home or text.startswith(home + os.sep) else text


def fetch_malicious_extensions(fetch=None):
    """Return the lower-cased IDs Microsoft lists as malicious in the VS Code marketplace control file."""
    if fetch is None:
        def fetch(url):
            request = urllib.request.Request(url, headers={"User-Agent": "aeppo"})
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 (fixed https URL)
                return json.loads(response.read(8 * 1024 * 1024).decode("utf-8"))
    data = fetch(MARKETPLACE_CONTROL_URL)
    malicious = data.get("malicious") if isinstance(data, dict) else None
    if not isinstance(malicious, list):
        raise ValueError("unexpected marketplace control file")
    return {item.lower() for item in malicious if isinstance(item, str)}


def tool_label(source, tool, home=None):
    """Name a tool and where it is installed: the same tool can be installed in several places."""
    kind = _KINDS[source.kind] if source.kind not in {"extensions", "mcp", "startup"} else source.label
    return "{} {} ({})".format(kind, tool.name, display(tool.location, home))


_HOMEBREW_PREFIXES = ("/opt/homebrew/", "/usr/local/", "/home/linuxbrew/.linuxbrew/")


def _npm_prefix(root):
    """The npm prefix a global node_modules folder belongs to: PREFIX/lib/node_modules, or PREFIX/node_modules on Windows."""
    return root.parent.parent if root.parent.name == "lib" else root.parent


def upgrade_command(source, tool, home=None):
    """The command that upgrades ``tool`` where it is installed."""
    name = tool.name.split(", ")[0]
    if source.kind == "npm":
        # npm and corepack in Homebrew's prefix ship with Homebrew's node formula.
        if name in {"npm", "corepack"} and str(source.root).startswith(_HOMEBREW_PREFIXES):
            return "brew upgrade node"
        # Plain ``npm install -g`` installs into the prefix of whichever node is first on PATH, which
        # is often not the one (nvm, Volta, Homebrew) that holds this copy; name the prefix.
        prefix = display(_npm_prefix(source.root), home)
        return "npm install -g --prefix {} {}@latest".format(prefix if " " not in prefix else '"{}"'.format(prefix), name)
    return _UPGRADE[source.kind].format(name)


_UPGRADE = {"npm": "npm install -g {}@latest", "pnpm": "pnpm add -g {}@latest", "pipx": "pipx upgrade {}", "cargo": "cargo install --locked {}"}
# Findings whose recommendation is shown in place of an upgrade command.
_NOTE_RULES = {"PROC001", "NPM001", "EXT001", "EXT002", "BREW001", "MCP001", "MCP002", "MCP003", "MCP004", "PER001", "PER002", "PER003", "PER004", "PER005", "CRED001", "CRED002", "CRED003", "CRED004"}


def tool_rows(inventory, found, home=None):
    """Group findings by installed tool: [(level, source, tool, findings)], worst first."""
    by_label = {}
    for finding in found:
        by_label.setdefault(finding.path, []).append(finding)
    rows = []
    for source, tools in inventory:
        for tool in tools:
            items = by_label.get(tool_label(source, tool, home), []) + by_label.get(display(tool.location, home), [])
            if items:
                rows.append((verdict(items), source, tool, items))
    rank = {"danger": 0, "review": 1, "clear": 2}
    return sorted(rows, key=lambda row: (rank[row[0]], -sum(item.severity == "high" for item in row[3]), row[2].name))


def _counts(items):
    order = ("high", "medium", "low")
    counts = [(level, sum(1 for item in items if item.severity == level)) for level in order]
    return ", ".join("{} {}".format(count, level) for level, count in counts if count)


def findings(inventory, results=None, malicious=None, details=None, home=None):
    """Return findings for vulnerable or malicious packages and risky editor extensions."""
    found = []
    entries = []
    for source, tools in inventory:
        for tool in tools:
            label = tool_label(source, tool, home)
            entries.extend((label, None, package) for package in tool.packages)
            location = display(tool.location, home)
            for note in tool.extra.get("notes", []):
                rule_id, message = note[0], note[1]
                line = note[2] if len(note) > 2 else 1
                finding = make_finding(label, line, rule_id, message)
                if len(note) > 3 and note[3]:
                    finding.severity = note[3]
                found.append(finding)
            if source.kind in {"brew", "cask"} and tool.extra.get("receipt") and not _official_tap(tool.extra.get("tap")):
                tap = tool.extra.get("tap")
                origin = "the third-party tap {}".format(tap) if isinstance(tap, str) and tap else "a local or unknown formula file, not a tap"
                found.append(make_finding(location, 1, "BREW001", "{} {} {} was installed from {}.".format(_KINDS[source.kind], tool.name, tool.version, origin)))
            if source.kind != "extensions":
                continue
            if malicious is not None and tool.name in malicious:
                finding = make_finding(location, 1, "EXT001", "{} {} is on the marketplace's list of malicious extensions.".format(tool.name, tool.version))
                found.append(finding)
            elif tool.extra.get("source") == "vsix":
                found.append(make_finding(location, 1, "EXT002", "{} {} was installed from a .vsix file, not from the marketplace.".format(tool.name, tool.version)))
    if results is not None:
        # One tool can list the same package version twice (top level and lockfile); report it once.
        unique = list({(label, package.ecosystem, package.name, package.version): (label, target, package) for label, target, package in entries}.values())
        found.extend(finding for finding, _target in rules_vulns.findings_for(unique, results, details))
    return found


def packages_of(inventory):
    return {(package.ecosystem, package.name, package.version) for _source, tools in inventory for tool in tools for package in tool.packages}


def verdict(found):
    if any(finding.rule_id in {"MAL001", "EXT001", "NPM001"} or (finding.rule_id == "PROC001" and finding.severity == "high") for finding in found):
        return "danger"
    if any(SEVERITY_ORDER.get(finding.severity, 1) >= SEVERITY_ORDER["medium"] for finding in found):
        return "review"
    return "clear"


_VERDICT_TEXT = {
    "danger": "DANGER: a malicious package or extension is installed, npm itself was modified, or a hidden loader is running. Remove it and treat this machine's credentials as exposed.",
    "review": "REVIEW: installed tools have known vulnerabilities or came from outside the marketplace; upgrade or check them.",
    "clear": "NO KNOWN ISSUES in the installed versions that were checked (this is not a guarantee of safety).",
}
_EXIT = {"danger": 3, "review": 1, "clear": 0}


def _version_text(source, tool):
    """" 1.2.3" after a tool's name; nothing for projects, startup items, config files and MCP servers without a pinned version."""
    if source.kind in {"projects", "startup", "shell", "git", "credentials", "envfiles", "processes"} or (source.kind == "mcp" and not tool.version):
        return ""
    return " " + (tool.version or "?")


def _text_report(inventory, found, details, level, checked, home, show_details=False):
    lines = ["aeppo inventory", "", "Installed:"]
    for source, tools in inventory:
        package_count = len({(p.ecosystem, p.name, p.version) for tool in tools for p in tool.packages})
        extra = ", {} package version(s)".format(package_count) if source.kind not in _NO_PACKAGES else ""
        if source.kind == "projects":
            lines.append("  projects ({}): {} with lockfiles{}".format(display(source.root, home), len(tools), extra))
            continue
        lines.append("  {} ({}): {} {}{}".format(source.label, display(source.root, home), len(tools), _COUNT_WORD.get(source.kind, "installed"), extra))
    if not inventory:
        lines.append("  No global npm/pnpm packages, pipx apps, cargo crates, Homebrew formulae or editor extensions were found in the usual places.")
    lines += ["", _VERDICT_TEXT[level]]
    if not checked:
        lines.append("(offline: versions were not looked up)")
    rows = tool_rows(inventory, found, home)
    if rows:
        lines += ["", "Tools with known issues, worst first:"]
        marks = {"danger": "DANGER", "review": "REVIEW", "clear": "low"}
        for row_level, source, tool, items in rows:
            packages = {item.message.split(" (")[0] for item in items if item.rule_id == "VULN001"}
            advisories = [item for item in items if item.rule_id in {"VULN001", "MAL001"}]
            notes = [item for item in items if item.rule_id in _NOTE_RULES]
            what = "{} advisory(ies) in {} package version(s)".format(len(advisories), len(packages)) if packages else items[0].message
            lines.append("  [{}] {}{} ({}): {} ({})".format(marks[row_level], tool.name, _version_text(source, tool), source.label, what, _counts(items)))
            lines.append("      in " + display(tool.location, home))
            if source.kind == "projects":
                package_rows = rules_vulns.package_rows(items, details)
                for row in package_rows[:5]:
                    lines.append("      -> {} {} ({}): {}".format(row["name"], row["version"], row["counts"], row["action"]))
                if len(package_rows) > 5:
                    lines.append("      -> and {} more package version(s); see --details".format(len(package_rows) - 5))
                continue
            if packages and source.kind == "mcp":
                lines.append("      -> pin a version without known advisories in {}".format(display(tool.location, home)))
            elif packages and source.kind in _UPGRADE:
                lines.append("      -> {}  (then run aeppo inventory again)".format(upgrade_command(source, tool, home)))
            shown = set()
            for item in notes:
                if item.message != what:
                    lines.append("      also: " + item.message)
                if item.rule_id not in shown:
                    shown.add(item.rule_id)
                    lines.append("      -> " + item.recommendation)
    if show_details:
        order = {"high": 0, "medium": 1, "low": 2}
        lines += ["", "Every finding:"]
        for finding in sorted(found, key=lambda item: (order.get(item.severity, 1), item.path, item.message)):
            lines.append("  [{}|{}] {}: {}".format(finding.rule_id, finding.severity, finding.path, finding.message))
        lines.extend(rules_vulns.summary(found, details))
    elif found:
        lines += ["", "Every advisory, with the package that has it: aeppo inventory --details"]
    return "\n".join(lines)


def _html_report(inventory, found, details, level, checked, home):
    from aeppo import report_html
    from aeppo.report_html import _e

    rows = tool_rows(inventory, found, home)
    parts = ['<header><h1>aeppo inventory</h1><div class="sub">{}</div></header>'.format(
        _e("Checked {}{}".format(datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "" if checked else " · offline, versions not looked up")))]
    label = {"danger": "DANGER", "review": "REVIEW", "clear": "NO KNOWN ISSUES"}[level]
    banner = ['<div class="banner {}"><strong>{}</strong>{}'.format(level, label, _e(_VERDICT_TEXT[level][len(label):].lstrip(": ")))]
    if rows:
        banner.append('<ul class="reasons">')
        for index, (row_level, source, tool, items) in enumerate(rows[:10]):
            if row_level == "clear":
                continue
            banner.append('<li><a href="#t{}">{}</a> <span class="muted">{} · <span class="mono">{}</span></span> {}</li>'.format(
                index, _e(tool.name), _e(source.label), _e(display(tool.location, home)), _e(_counts(items))))
        banner.append("</ul>")
    banner.append("</div>")
    parts.append("".join(banner))

    parts.append('<h2>What was checked</h2><div class="cards">')
    by_tool = {}
    for _row_level, source, tool, items in rows:
        by_tool[id(tool)] = items
    for source, tools in inventory:
        items = [item for tool in tools for item in by_tool.get(id(tool), [])]
        worst = report_html._worst(items)
        packages = len({(p.ecosystem, p.name, p.version) for tool in tools for p in tool.packages})
        count = "{} {}".format(len(tools), _COUNT_WORD.get(source.kind, "installed"))
        if source.kind not in _NO_PACKAGES:
            count += " · {} package version(s)".format(packages)
        status = "{} with issues ({})".format(sum(1 for tool in tools if id(tool) in by_tool), _counts(items)) if items else "no known issues"
        parts.append('<div class="card s-{}"><h3>{}</h3><div class="n mono">{}</div><p>{}</p><p class="muted">{}</p></div>'.format(
            worst or "none", _e(source.label), _e(display(source.root, home)), _e(count), _e(status)))
    if not inventory:
        parts.append('<p class="muted">No global npm/pnpm packages, pipx apps, cargo crates, Homebrew formulae or editor extensions were found in the usual places.</p>')
    parts.append("</div>")

    if rows:
        parts.append("<h2>Tools with known issues</h2>")
    for index, (row_level, source, tool, items) in enumerate(rows):
        worst = report_html._worst(items)
        version = _version_text(source, tool)
        head = '<header><span class="badge b-{w}">{w}</span><span class="mono">{n}</span><span class="muted">{s} · {c}</span><span class="fold muted"></span></header>'.format(
            w=_e(worst), n=_e(tool.name + version), s=_e(source.label), c=_e(_counts(items)))
        body = ['<p class="muted mono">{}</p>'.format(_e(display(tool.location, home)))]
        if source.kind in _UPGRADE and not any(item.rule_id in _NOTE_RULES for item in items):
            body.append('<p>Upgrade: <code class="cmd">{}</code> then check again.</p>'.format(_e(upgrade_command(source, tool, home))))
        for item in items:
            if item.rule_id in _NOTE_RULES:
                body.append('<p><span class="badge b-{s}">{s}</span> <code>{r}</code> {m}</p><p class="muted">{c}</p>'.format(s=_e(item.severity), r=_e(item.rule_id), m=_e(item.message), c=_e(item.recommendation)))
        package_rows = rules_vulns.package_rows(items, details)
        if package_rows:
            table = ['<div class="tablewrap"><table><thead><tr><th>Package</th><th>Advisories</th><th>What to do</th><th>IDs</th></tr></thead><tbody>']
            for package in package_rows:
                action_class = "b-high" if package["malware"] else ""
                table.append('<tr><td class="mono">{} {} <span class="muted">({})</span></td><td>{}</td><td><span class="action {}">{}</span></td><td>{}</td></tr>'.format(
                    _e(package["name"]), _e(package["version"]), _e(package["ecosystem"]), _e(package["counts"]), action_class, _e(package["action"]), report_html.advisory_links(package["advisories"])))
            table.append("</tbody></table></div>")
            body.append("".join(table))
        opened = " open" if row_level != "clear" and index < 5 else ""
        parts.append('<section class="file tool" id="t{}"><details{}><summary>{}</summary><div class="body">{}</div></details></section>'.format(index, opened, head, "".join(body)))

    parts.append("<h2>Everything installed</h2>")
    for source, tools in inventory:
        listing = []
        for tool in sorted(tools, key=lambda item: item.name.lower()):
            items = by_tool.get(id(tool), [])
            worst = report_html._worst(items)
            dot = "t-high" if worst == "high" else "t-medium" if worst else "t-clean"
            version = _version_text(source, tool)
            runs = ' <span class="muted mono">{}</span>'.format(_e(tool.extra["runs"])) if tool.extra.get("runs") else ""
            listing.append('<li class="{}"><span class="dot"></span><span class="mono">{}</span>{}{}</li>'.format(dot, _e(tool.name + version), runs, " " + _e(_counts(items)) if items else ""))
        parts.append('<details class="tree-block"><summary><strong>{}</strong> <span class="muted mono">{}</span> <span class="muted">({})</span></summary><ul class="installed">{}</ul></details>'.format(
            _e(source.label), _e(display(source.root, home)), len(tools), "".join(listing)))

    parts.append("<footer><p>aeppo read metadata files only and ran none of the installed tools. Only package names, ecosystems and versions were sent to OSV.dev. "
                 "A clean result means nothing known, not safe.</p><p>Paths under your home folder are shown as ~.</p></footer>")
    return report_html.page("aeppo inventory", "".join(parts))


def _json_report(inventory, found, level, checked, home):
    return json.dumps({
        "verdict": level,
        "checked_online": checked,
        "sources": [{
            "kind": source.kind,
            "label": source.label,
            "location": display(source.root, home),
            "installed": [dict({"name": tool.name, "version": tool.version, "packages": len(tool.packages)}, **({"runs": tool.extra["runs"]} if tool.extra.get("runs") else {})) for tool in tools],
        } for source, tools in inventory],
        "findings": [{"rule_id": item.rule_id, "severity": item.severity, "where": item.path, "message": item.message, "recommendation": item.recommendation} for item in found],
    }, indent=2)


def _sarif_report(inventory, found, home):
    """SARIF 2.1.0 for editors and other tools. Paths under the home folder are relative to the
    HOME base, which is described but not given, so the file does not carry the user name."""
    from aeppo.report import format_sarif

    home_text = str(Path(home) if home else Path.home())
    places = {}
    for source, tools in inventory:
        for tool in tools:
            places[tool_label(source, tool, home)] = tool.location
            places.setdefault(display(tool.location, home), tool.location)

    def location_for(finding):
        place = places.get(finding.path)
        text = str(place) if place is not None else finding.path
        if text.startswith("~"):
            text = home_text + text[1:]
        is_file = os.path.isfile(text)
        suffix = "" if is_file or text.endswith(("/", os.sep)) else "/"
        if text == home_text or text.startswith(home_text + os.sep):
            relative = os.path.relpath(text, home_text).replace(os.sep, "/")
            artifact = {"uri": urllib.parse.quote("" if relative == "." else relative + suffix), "uriBaseId": "HOME"}
        elif os.path.isabs(text):
            artifact = {"uri": Path(text).as_uri() + suffix}
        else:
            artifact = {"uri": urllib.parse.quote(text)}
        physical = {"artifactLocation": artifact}
        if is_file and finding.line >= 1:
            physical["region"] = {"startLine": finding.line}
        return physical

    def message_for(finding):
        prefix = "{}: ".format(finding.path) if finding.path in places and places[finding.path] is not None and finding.path != display(places[finding.path], home) else ""
        return "{}{} {}".format(prefix, finding.message, finding.recommendation)

    def fingerprint_for(finding):
        if finding.fingerprint:
            return finding.fingerprint
        return hashlib.sha256("\0".join((finding.rule_id, finding.path, finding.message)).encode("utf-8")).hexdigest()[:32]

    document = json.loads(format_sarif(found, location_for=location_for, message_for=message_for, fingerprint_for=fingerprint_for))
    document["runs"][0]["originalUriBaseIds"] = {"HOME": {"description": {"text": "Your home folder. Left out so the report does not carry your user name; point your SARIF viewer at it to open the files."}}}
    document["runs"][0]["automationDetails"] = {"id": "aeppo/inventory/"}
    return json.dumps(document, indent=2)


class InventoryError(Exception):
    pass


Evaluation = namedtuple("Evaluation", "inventory found details level checked")


def evaluate(offline=False, projects=(), home=None, env=None, system_paths=True, client=None, fetch_marketplace=None, quiet=False):
    """Collect the inventory and look it up; return an Evaluation. Raises InventoryError when OSV fails."""
    def note(message):
        if not quiet:
            print(message, file=sys.stderr)

    errors = []
    sources = discover(home, env, system_paths)
    for directory in projects:
        if not Path(directory).is_dir():
            raise InventoryError("{} is not a directory".format(directory))
        root = Path(os.path.abspath(str(directory)))
        sources.append(Source("projects", "project", root))
        for folder in [root] + sorted(path for path in root.iterdir() if path.is_dir() and not path.name.startswith(".")):
            sources += [Source("mcp", "project MCP servers", path) for path in mcp.project_configs(folder)]
            if credentials.env_files(folder, str):
                sources.append(Source("envfiles", "project .env files", folder))
    inventory = collect(sources, errors, home, env)
    for message in errors:
        note("aeppo: warning: skipped {}".format(message))
    details = {}
    results = malicious = None
    if not offline:
        packages = packages_of(inventory)
        client = client or osv.Client(cache_dir=osv.default_cache_dir())
        try:
            results = client.query(packages) if packages else {}
        except osv.OSVError as error:
            raise InventoryError("could not check versions with OSV.dev: {}".format(error))
        note("aeppo: checked {} package version(s) against OSV.dev".format(len(packages)))
        if any(source.kind == "extensions" for source, _tools in inventory):
            try:
                malicious = fetch_malicious_extensions(fetch_marketplace)
            except (OSError, ValueError) as error:
                note("aeppo: warning: could not read the marketplace's malicious-extension list: {}".format(error))
    found = findings(inventory, results, malicious, details, home)
    return Evaluation(inventory, found, details, verdict(found), not offline)


def run(output_format="text", output=None, offline=False, show_details=False, projects=(), home=None, env=None, system_paths=True, client=None, fetch_marketplace=None):
    """Run the inventory and print or write the report; return the exit code (3, 1, 0, or 2 on error)."""
    try:
        result = evaluate(offline, projects, home, env, system_paths, client, fetch_marketplace)
    except InventoryError as error:
        print("aeppo: error: {}".format(error), file=sys.stderr)
        return 2
    inventory, found, details, level = result.inventory, result.found, result.details, result.level
    if output_format == "json":
        report = _json_report(inventory, found, level, not offline, home)
    elif output_format == "html":
        report = _html_report(inventory, found, details, level, not offline, home)
    elif output_format == "sarif":
        report = _sarif_report(inventory, found, home)
    else:
        report = _text_report(inventory, found, details, level, not offline, home, show_details)
    if output:
        try:
            Path(output).write_text(report + "\n", encoding="utf-8")
        except OSError as error:
            print("aeppo: cannot write {}: {}".format(output, error.strerror or error), file=sys.stderr)
            return 2
        print("aeppo: wrote the inventory to {} (verdict: {})".format(output, level), file=sys.stderr)
    else:
        print(report)
    return _EXIT[level]
