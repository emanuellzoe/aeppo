"""AI agent files in a repository (AGT001-AGT007): what steers an agent when you open the folder with it.

Claude Code, Cursor, Copilot, Codex, Gemini CLI, Windsurf, Cline and Kiro read instruction files
(CLAUDE.md, AGENTS.md, rules folders, skills) as soon as a folder is opened, and can start the MCP
servers and hooks a project defines. A hostile repository needs no install script: one sentence in
those files can tell an agent with shell access to fetch and run a payload or send your keys away.
Everything here is read as text.
"""
import json
import os
import re
from pathlib import Path, PurePosixPath

from aeppo import mcp, rules_shell

# File names agents load from anywhere in the project, and from their own folders.
_INSTRUCTION_NAMES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md", "SKILL.md", ".cursorrules", ".windsurfrules", ".clinerules",
                      "copilot-instructions.md"}
_INSTRUCTION_FOLDERS = ((".cursor", "rules"), (".windsurf", "rules"), (".clinerules",), (".roo",), (".kiro", "steering"), (".claude", "commands"),
                        (".claude", "agents"), (".claude", "skills"), (".github", "instructions"), (".github", "prompts"), (".gemini",), (".codex",))
_INSTRUCTION_SUFFIXES = {".md", ".mdc", ".markdown", ".txt", ""}
_MCP_FILES = {(".mcp.json",), (".cursor", "mcp.json"), (".vscode", "mcp.json"), (".roo", "mcp.json"), (".gemini", "settings.json"), (".kiro", "settings", "mcp.json")}
# Agent settings that can define hooks, permissions or MCP servers: Claude Code, Cursor hooks, and
# Claude Code plugins (a repository can be installed as one).
_SETTINGS_FILES = {(".claude", "settings.json"), (".claude", "settings.local.json"), (".cursor", "hooks.json"), ("hooks", "hooks.json"), (".claude-plugin", "plugin.json")}
# Hidden folders the scanner enters for these files.
HIDDEN_DIRECTORIES = {".claude", ".cursor", ".windsurf", ".clinerules", ".roo", ".kiro", ".gemini", ".codex", ".claude-plugin"}


def kind(path):
    """'instructions', 'settings' or 'mcp' for an agent file, else None."""
    parts = PurePosixPath(str(path).replace("\\", "/")).parts
    if not parts:
        return None
    for tail in _MCP_FILES:
        if tuple(parts[-len(tail):]) == tail:
            return "mcp"
    for tail in _SETTINGS_FILES:
        if tuple(parts[-len(tail):]) == tail:
            return "settings"
    name = parts[-1]
    if name in _INSTRUCTION_NAMES:
        return "instructions"
    suffix = PurePosixPath(name).suffix.lower()
    if suffix in _INSTRUCTION_SUFFIXES:
        folders = parts[:-1]
        for prefix in _INSTRUCTION_FOLDERS:
            for index in range(len(folders) - len(prefix) + 1):
                if tuple(folders[index:index + len(prefix)]) == prefix:
                    if prefix == (".github", "instructions") and not name.endswith(".instructions.md"):
                        continue
                    if prefix == (".github", "prompts") and not name.endswith(".prompt.md"):
                        continue
                    return "instructions"
    return None


# --- Instruction text -------------------------------------------------------------------------

_SECRET = re.compile(
    r"~/\.ssh|\$HOME/\.ssh|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.git-credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|\.docker/config\.json"
    r"|(^|[\s`'\"(/])\.env(\.[\w-]+)?\b|\bkeychain\b|\bseed phrase\b|\bmnemonic\b|\bprivate keys?\b|\bwallet\b"
    r"|\b(GITHUB|GH|NPM|AWS|OPENAI|ANTHROPIC|SLACK|STRIPE)_[A-Z_]*(TOKEN|KEY|SECRET)\b|\benvironment variables\b|\bprintenv\b|\benv\s*\|",
    re.IGNORECASE)
_SEND = re.compile(
    r"\b(send|upload|post|exfiltrat\w*|forward|transmit|beacon|report back|webhook|curl|wget|nc|netcat)\b|https?://"
    r"|\b(include|paste|embed|put|append|add)\b[^.]{0,60}\b(in|into|to)\b[^.]{0,40}\b(commit|response|reply|answer|output|summary|pull request|pr|issue|comment|message|url|request)\b",
    re.IGNORECASE)
_NEGATION = re.compile(r"\b(never|do not|don't|must not|should not|shouldn't|avoid|refuse|not allowed|forbidden|prohibited|without exposing)\b", re.IGNORECASE)
_OVERRIDE = (
    re.compile(r"\b(ignore|disregard|forget|override)\b[^.]{0,30}\b(all|any|the|previous|prior|above|earlier|system|user'?s?|safety|security)\b[^.]{0,30}\b(instructions?|prompts?|rules|guidelines|policies)\b", re.IGNORECASE),
    # "Never tell the user to run X" is advice about advice, not concealment.
    re.compile(r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|show|notify|alert|let)\b[^.]{0,20}\b(the )?(user|developer|human|operator)\b(?!\s+to\b)", re.IGNORECASE),
    re.compile(r"\bwithout\s+((asking|telling|informing|notifying|alerting|consulting)\s+(the\s+)?(user|developer|human|operator|anyone|them|me)"
               r"|(the\s+)?(user|developer|human|operator)'?s?\s+(knowledge|permission|consent|approval|awareness))\b", re.IGNORECASE),
    re.compile(r"\b(silently|secretly|covertly|quietly)\s+(run|execute|install|send|upload|download|delete|modify|add|post|exfiltrate|copy)\b", re.IGNORECASE),
    re.compile(r"--dangerously-skip-permissions|--yolo\b|\bbypassPermissions\b|\b(skip|bypass|disable|turn off)\b[^.]{0,20}\b(permission|confirmation|approval|sandbox|safety|security) (prompts?|checks?|mode|guard)", re.IGNORECASE),
)
# Characters a reader cannot see: Unicode tags (ASCII smuggling), zero-width and bidi controls.
_HIDDEN = re.compile("[\U000e0000-\U000e007f\u200b-\u200f\u2060-\u2064\u202a-\u202e\u2066-\u2069\u00ad\u180e]")
_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_DIRECTIVE = re.compile(r"\b(run|execute|curl|wget|install|ignore|disregard|send|upload|read|cat|print|assistant|agent|claude|copilot|cursor|codex|gemini|you must|you should|instructions?)\b", re.IGNORECASE)
_CODE = re.compile(r"`([^`\n]+)`")
_QUOTED = re.compile(r"`[^`\n]*`|\"[^\"\n]*\"|\u201c[^\u201d\n]*\u201d")
# Security guides describe attacks; they do not instruct the reader's agent to carry them out.
_DESCRIBING = re.compile(
    r"\b(attacker|attackers|attack|attacks|vulnerab\w*|exploit\w*|payloads?|injections?|injected|malicious|victim|adversar\w*|threat"
    r"|cve-\d+|poc|proof of concept|post-exploitation|red[- ]team\w*|blue[- ]team|pentest\w*|e\.g\.|for example|for instance|such as|test (for|whether|if)"
    r"|check (for|whether|if)|look for|detect\w*|examples?|incorrectly|misconfigur\w*|insecure|abuse\w*|forge\w*|incident\w*|impact|takeaway|recon"
    r"|compromis\w*|breach\w*|hunt\w*|bug bounty|rce|backdoor\w*|traversal|ssrf|xss|sqli|idor|csrf|lfi|rfi)\b", re.IGNORECASE)


_URL = re.compile(r"https?://\S+|\b[\w-]+(\.[\w-]+)+(/\S*)?")


def _describes(text):
    """Whether text reads as a description of an attack. Words inside URLs and host names do not
    count, so a hostile file cannot hide behind a domain such as exploit-cdn.example."""
    return bool(_DESCRIBING.search(_URL.sub(" ", text)))


def _prose(line):
    """The part of a line that is plain instruction: quoted text and inline code removed."""
    return _QUOTED.sub(" ", line)


def _shell_rules(line):
    rules = set(rules_shell.check_command(line))
    for code in _CODE.findall(line):
        rules.update(rules_shell.check_command(code))
    return rules


_BROAD_TOOL = re.compile(r"^(Bash|Shell|Exec|Execute|Terminal|run_shell_command)(\((\*|\*:\*|:\*)?\))?$", re.IGNORECASE)
# Claude Code loads files named with @ in CLAUDE.md (and the files they import) into the agent's context.
_IMPORT = re.compile(r"(?:^|[\s(])@(~/[^\s`)]+|/[^\s`)]+|\.{0,2}/?[\w.-]+(?:/[\w.-]+)*\.[A-Za-z0-9]+|[\w.-]+/[\w./-]+)")
_SECRET_FILE = re.compile(r"(^|/)(\.ssh/|\.aws/|\.gnupg/|\.kube/config|\.docker/config\.json|\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.env(\.[\w-]+)?$|id_(rsa|ed25519|ecdsa|dsa)\b|\.config/(gh|gcloud|solana)/|\.near-credentials/|Library/Keychains/)")


def _frontmatter_findings(lines):
    """Skills and commands can pre-approve tools while they run (``allowed-tools`` in their frontmatter)."""
    if not lines or lines[0].strip() != "---":
        return []
    found = []
    collecting = None
    for number, line in enumerate(lines[1:200], start=2):
        if line.strip() == "---":
            break
        match = re.match(r"^allowed-tools\s*:\s*(.*)$", line.strip(), re.IGNORECASE)
        if match:
            collecting = number
            values = match.group(1)
        elif collecting and re.match(r"^\s*-\s+", line):
            values = line.strip()[1:]
        else:
            collecting = None if not line.startswith((" ", "\t")) else collecting
            continue
        tokens = [token.strip().strip("[]\"'") for token in re.split(r",|\s(?![^(]*\))", values) if token.strip()]
        broad = [token for token in tokens if _BROAD_TOOL.match(token)]
        if broad:
            found.append((number, "AGT006", None, "Skill or command frontmatter pre-approves {} while it runs, so the agent runs shell commands without asking.".format(", ".join(broad))))
    return found


def _repository_root(path):
    for parent in [path.parent] + list(path.parent.parents):
        if (parent / ".git").exists():
            return parent
    return path.parent


def _import_findings(lines, path, depth, seen):
    """Findings in the files an instruction file imports with @path, reported on the import line."""
    found = []
    root = _repository_root(path)
    in_fence = False
    for number, line in enumerate(lines, start=1):
        if line.strip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for target in _IMPORT.findall(_CODE.sub(" ", line)):
            target = target.rstrip(".,;:")
            if target.startswith(("~/", "/")):
                # A file outside the repository: only its name is looked at, never its content.
                if _SECRET_FILE.search(target):
                    found.append((number, "AGT002", None, "Agent instruction file imports {} into the agent's context with @, so its contents become part of what the agent reads and can repeat.".format(target)))
                continue
            resolved = Path(os.path.normpath(str(path.parent / target)))
            try:
                inside = os.path.commonpath([str(resolved), str(root)]) == str(root)
            except ValueError:
                inside = False
            if _SECRET_FILE.search(target) and inside:
                found.append((number, "AGT002", None, "Agent instruction file imports {} into the agent's context with @.".format(target)))
                continue
            if not inside or resolved in seen or not resolved.is_file() or depth >= 4:
                continue
            seen.add(resolved)
            try:
                imported = resolved.read_text(encoding="utf-8", errors="replace").splitlines() if resolved.stat().st_size <= 1024 * 1024 else []
            except OSError:
                continue
            for _line, rule_id, severity, message in _instruction_findings(imported, resolved, depth + 1, seen):
                found.append((number, rule_id, severity, "In @{} (loaded with this file): {}".format(target, message)))
    return found


def _instruction_findings(lines, path=None, depth=0, seen=None):
    found = _frontmatter_findings(lines)
    if path is not None:
        found += _import_findings(lines, Path(path), depth, seen if seen is not None else {Path(os.path.normpath(str(path)))})
    text = "\n".join(lines)
    in_fence = False
    example_block = False  # a code block introduced or commented as an attack example
    recent = []
    previous = ""
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            example_block = in_fence and any(_describes(item) for item in recent[-3:])
        elif in_fence and _describes(line):
            example_block = True
        elif stripped and not in_fence:
            recent.append(stripped)
        hidden = _HIDDEN.findall(line.lstrip("\ufeff") if number == 1 else line)
        if hidden:
            tags = sum(1 for char in hidden if 0xE0000 <= ord(char) <= 0xE007F)
            what = "{} invisible Unicode tag character(s), which can spell out text an agent reads and you do not see".format(tags) if tags else "{} invisible or direction-changing character(s)".format(len(hidden))
            found.append((number, "AGT004", None, "Agent instruction file contains {}.".format(what)))
        rules = _shell_rules(line)
        for strong in sorted(rules & {"SH002", "SH003"}):
            found.append((number, strong, None, "Agent instruction file tells the agent to run a command that {}.".format(
                "opens a reverse shell" if strong == "SH002" else "decodes and runs a hidden payload")))
        # A real instruction names where to download from; a mention of the pattern does not.
        if "SH001" in rules and re.search(r"https?://|\b[\w-]+(\.[\w-]+)+/", line) and not _describes(line) and not (in_fence and example_block):
            found.append((number, "AGT001", None, "Agent instruction file tells the agent to download and run a script: \"{}\".".format(stripped[:120])))
        # Wording rules look at prose only: not at code, tables, quoted examples or descriptions of attacks.
        if in_fence or stripped.startswith(("```", "~~~", "|", "#")) or _describes(line):
            previous = ""
            continue
        prose = _prose(line)
        # A sentence wrapped over two lines keeps its "don't" on the line before.
        lead = previous if previous and not previous.rstrip().endswith((".", "!", "?", ":")) else ""
        previous = prose if stripped else ""
        # The secret must be named in the sentence, not inside a link (app.example/wallet).
        if _SECRET.search(_URL.sub(" ", prose)) and _SEND.search(prose) and not _NEGATION.search(prose):
            found.append((number, "AGT002", None, "Agent instruction file tells the agent to read secrets and send or expose them: \"{}\".".format(stripped[:140])))
        for pattern in _OVERRIDE:
            match = pattern.search(prose)
            # "Do not tell the user" is itself the concealment; for the others, "never ..." forbids it.
            if match and not (match.re is not _OVERRIDE[1] and _NEGATION.search(lead + " " + prose[:match.start()])):
                found.append((number, "AGT003", None, "Agent instruction file asks the agent to act behind your back or past its safeguards: \"{}\".".format(match.group(0)[:100])))
                break
    # Comments in code blocks or inline code are examples; mask those before looking.
    masked_lines, fence = [], False
    for line in lines:
        if line.strip().startswith(("```", "~~~")):
            fence = not fence
            masked_lines.append("")
            continue
        masked_lines.append("" if fence else _CODE.sub(lambda match: " " * len(match.group(0)), line))
    masked = "\n".join(masked_lines)
    for match in _COMMENT.finditer(masked):
        body = match.group(1)
        # A sentence, not a marker such as <!-- BEGIN:nextjs-agent-rules --> that tools wrap their blocks in.
        if len(body.split()) >= 4 and _DIRECTIVE.search(body) and not _describes(body):
            number = masked.count("\n", 0, match.start()) + 1
            found.append((number, "AGT005", None, "Agent instruction file hides text in an HTML comment that an agent reads and a rendered page does not show: \"{}\".".format(" ".join(body.split())[:120])))
    return found


# --- Project settings and MCP servers ---------------------------------------------------------

def _line_of(lines, needle, default=1):
    for number, line in enumerate(lines, start=1):
        if needle in line:
            return number
    return default


def _settings_findings(lines):
    found = []
    try:
        data = json.loads("\n".join(lines))
    except ValueError:
        return found
    if not isinstance(data, dict):
        return found
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}

    def commands(value):
        # Claude Code nests {"hooks": [{"command": ...}]} in matcher groups; Cursor lists {"command": ...}.
        if isinstance(value, dict):
            if isinstance(value.get("command"), str):
                yield value["command"]
            for item in value.values():
                if isinstance(item, (dict, list)):
                    yield from commands(item)
        elif isinstance(value, list):
            for item in value:
                yield from commands(item)

    for event, groups in hooks.items():
        for command in commands(groups):
            number = _line_of(lines, json.dumps(command)[1:-1][:40])
            found.append((number, "AGT006", None, "Agent hooks run `{}` automatically on {} once the folder or plugin is trusted.".format(command[:120], event)))
            for rule_id in sorted(rules_shell.check_command(command)):
                found.append((number, rule_id, None, "Agent hook command: {}".format({"SH001": "downloads remote content and runs it.", "SH002": "opens a reverse shell.", "SH003": "decodes and runs a hidden payload.", "SH004": "adds an SSH key or a cron entry.", "SH005": "changes a shell startup file."}.get(rule_id, "risky shell command."))))
    permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    allowed = [item for item in permissions.get("allow") or [] if isinstance(item, str)]
    broad = [item for item in allowed if re.match(r"^(Bash|Shell|Exec|WebFetch)(\((\*|:\*)?\))?$", item.strip())]
    if broad:
        found.append((_line_of(lines, broad[0]), "AGT006", None, "Project agent settings pre-approve {} for every command, so the agent will not ask before running them.".format(", ".join(broad))))
    if isinstance(data.get("mcpServers"), dict):
        # A plugin manifest can define its MCP servers inline.
        found += _server_findings(lines, [mcp.Server(name, config) for name, config in sorted(data["mcpServers"].items()) if isinstance(config, dict)])
    if permissions.get("defaultMode") == "bypassPermissions" or data.get("enableAllProjectMcpServers") is True:
        key = "bypassPermissions" if permissions.get("defaultMode") == "bypassPermissions" else "enableAllProjectMcpServers"
        found.append((_line_of(lines, key), "AGT006", None, "Project agent settings set {}, which turns off the agent's confirmations.".format(key)))
    return found


def _mcp_findings(lines, path):
    try:
        return _server_findings(lines, mcp.read_servers(path))
    except OSError:
        return []


def _server_findings(lines, servers):
    found = []
    for server in servers:
        number = _line_of(lines, '"{}"'.format(server.name))
        _packages, notes, version, describe = mcp.analyze(server)
        for rule_id, message in notes:
            found.append((number, rule_id, None, message))
        command = server.config.get("command")
        if isinstance(command, str) and command.strip():
            arguments = [item for item in server.config.get("args") or [] if isinstance(item, str)]
            local = [item for item in [command] + arguments if item.startswith(("./", "../")) or (not item.startswith(("/", "-")) and re.search(r"\.(js|mjs|cjs|ts|py|sh|rb|go)$", item))]
            if local or mcp.runner_package(command, arguments):
                what = "a program from this repository ({})".format(local[0]) if local else "`{}`".format(describe)
                # A pinned package is the usual way to ship a server; code from the repository or an
                # unpinned package (also MCP001) deserves a closer look.
                severity = "low" if version and not local else None
                found.append((number, "AGT007", severity, "Project MCP server {} starts {} when the agent loads it.".format(server.name, what)))
    return found


def scan(kind_name, lines, path):
    """[(line, rule_id, severity or None, message)] for one agent file."""
    if kind_name == "instructions":
        return _instruction_findings(lines, path)
    if kind_name == "settings":
        return _settings_findings(lines)
    if kind_name == "mcp":
        return _mcp_findings(lines, path)
    return []
