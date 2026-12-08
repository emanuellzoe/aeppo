"""Credentials an infostealer would take from this machine: where they are, never what they are.

Every reader looks for the presence of a credential (a key in a file, a private key header, a
token of a known format) and returns only where it is, what kind it is and how many there are.
No value is ever returned, printed or sent anywhere.
"""
import base64
import json
import os
import re
import stat
from pathlib import Path

from aeppo import persistence, rules_secrets

MAX_FILE_BYTES = 2 * 1024 * 1024

# Values that point somewhere else instead of holding the secret.
_REFERENCE = re.compile(r"^\s*[\"']?(\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{.*\}\}|<[^>]*>)?[\"']?\s*$")
_SECRET_NAME = re.compile(r"(?i)(token|secret|passw(or)?d|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|mnemonic|seed)")
_PROVIDERS = {"SEC001": "AWS access key", "SEC002": "GitHub token", "SEC003": "private key", "SEC004": "Slack token", "SEC005": "Stripe key",
              "SEC006": "OpenAI key", "SEC007": "Anthropic key", "SEC008": "Google API key"}


class Exposure:
    """One place that holds credentials: a name, a path, and [(rule_id, message, line)] notes."""

    def __init__(self, name, path, notes):
        self.name, self.path, self.notes = name, path, notes


def _read(path, limit=MAX_FILE_BYTES):
    with open(str(path), "rb") as handle:
        return handle.read(limit).decode("utf-8", "replace")


def _readable_by_others(path):
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return os.name != "nt" and bool(mode & (stat.S_IRGRP | stat.S_IROTH))


def _permission_note(paths, what, display):
    open_paths = [path for path in paths if _readable_by_others(path)]
    if not open_paths:
        return []
    where = display(open_paths[0]) if len(open_paths) == 1 else "{} files in {}".format(len(open_paths), display(Path(os.path.commonpath([str(path.parent) for path in open_paths]))))
    return [("CRED003", "{} can be read by other users of this machine ({}); run chmod 600 on it.".format(what, where), 1)]


def ssh_key_encrypted(text):
    """True when a PEM or OpenSSH private key is protected by a passphrase, None when it is not a private key."""
    if "PRIVATE KEY-----" not in text:
        return None
    if "BEGIN ENCRYPTED PRIVATE KEY" in text or re.search(r"^Proc-Type:\s*4,ENCRYPTED", text, re.MULTILINE):
        return True
    if "BEGIN OPENSSH PRIVATE KEY" in text:
        body = "".join(line.strip() for line in text.split("BEGIN OPENSSH PRIVATE KEY-----", 1)[1].split("-----END", 1)[0].splitlines())
        try:
            raw = base64.b64decode(body[:200] + "=" * (-len(body[:200]) % 4))
        except (ValueError, TypeError):
            return None
        magic = b"openssh-key-v1\0"
        if not raw.startswith(magic) or len(raw) < len(magic) + 4:
            return None
        length = int.from_bytes(raw[len(magic):len(magic) + 4], "big")
        return raw[len(magic) + 4:len(magic) + 4 + length] != b"none"
    return False


def _ssh(home, display):
    exposures = []
    folder = home / ".ssh"
    if not folder.is_dir():
        return exposures
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix == ".pub" or path.name in {"config", "authorized_keys", "authorized_keys2"} or path.name.startswith("known_hosts"):
            continue
        try:
            if path.stat().st_size > 64 * 1024:
                continue
            encrypted = ssh_key_encrypted(_read(path, 64 * 1024))
        except OSError:
            continue
        if encrypted is None:
            continue
        notes = [] if encrypted else [("CRED002", "SSH private key {} has no passphrase: whoever copies the file can use it.".format(path.name), 1)]
        notes += _permission_note([path], "SSH private key " + path.name, display)
        exposures.append(Exposure("SSH key " + path.name + ("" if encrypted else " (no passphrase)"), path, notes))
    return exposures


def _near(home, display):
    """NEAR CLI keeps full-access private keys (and often the seed phrase) as plain JSON."""
    root = home / ".near-credentials"
    if not root.is_dir():
        return []
    exposures = []
    for network in sorted(path for path in root.iterdir() if path.is_dir()):
        files = []
        for path in sorted(network.rglob("*.json")):
            try:
                data = json.loads(_read(path, 64 * 1024))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and isinstance(data.get("private_key"), str) and data["private_key"]:
                files.append(path)
        if not files:
            continue
        what = "{} NEAR {} private key file(s)".format(len(files), network.name)
        if network.name == "mainnet":
            notes = [("CRED002", "{} are stored unencrypted in {}: whoever copies them controls those accounts.".format(what, display(network)), 1)]
        else:
            notes = [("CRED001", "{} are stored in plain text in {}.".format(what, display(network)), 1)]
        notes += _permission_note(files, what, display)
        exposures.append(Exposure("NEAR keys ({}, {})".format(network.name, len(files)), network, notes))
    return exposures


def _solana(home, display):
    folder = home / ".config" / "solana"
    if not folder.is_dir():
        return []
    keypairs = []
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(_read(path, 16 * 1024))
        except (OSError, ValueError):
            continue
        if isinstance(data, list) and len(data) == 64 and all(isinstance(item, int) for item in data):
            keypairs.append(path)
    if not keypairs:
        return []
    what = "{} Solana keypair file(s)".format(len(keypairs))
    notes = [("CRED002", "{} are stored unencrypted in {}: whoever copies them controls those wallets.".format(what, display(folder)), 1)]
    return [Exposure("Solana keypairs ({})".format(len(keypairs)), folder, notes + _permission_note(keypairs, what, display))]


def _lines(path):
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return []
        return _read(path).splitlines()
    except OSError:
        return []


def _key_value_file(path, pattern, label, describe=None):
    """Count lines where ``pattern`` assigns a literal value; return (count, [descriptions])."""
    count, where = 0, []
    section = None
    for line in _lines(path):
        stripped = line.strip()
        header = re.match(r"^\[([^\]]+)\]", stripped)
        if header:
            section = header.group(1).strip()
            continue
        match = pattern.match(stripped)
        if match and not _REFERENCE.match(match.group("value")):
            count += 1
            if describe:
                where.append(describe(match, section))
    return count, where


def _token_files(home, env, display):
    """Well-known files where CLIs keep tokens and passwords in plain text."""
    exposures = []

    def add(path, what, count, where=()):
        if count:
            names = sorted(set(item for item in where if item))
            detail = " ({})".format(", ".join(names[:5]) + (", ..." if len(names) > 5 else "")) if names else ""
            notes = [("CRED001", "{} {} stored in plain text in {}{}.".format(count, what, display(path), detail), 1)]
            notes += _permission_note([path], what, display)
            exposures.append(Exposure("{} ({})".format(what, path.name), path, notes))

    npmrc = home / ".npmrc"
    count, where = _key_value_file(npmrc, re.compile(r"^(?P<scope>//[^:]*:)?(_authToken|_auth|_password)\s*=\s*(?P<value>.*)$"), "npm",
                                   lambda match, _section: (match.group("scope") or "//default").strip("/:"))
    add(npmrc, "npm token(s)", count, where)
    pypirc = home / ".pypirc"
    count, where = _key_value_file(pypirc, re.compile(r"^password\s*[=:]\s*(?P<value>.*)$"), "PyPI", lambda _match, section: section)
    add(pypirc, "PyPI password(s)", count, where)
    aws = Path(env["AWS_SHARED_CREDENTIALS_FILE"]) if env.get("AWS_SHARED_CREDENTIALS_FILE") else home / ".aws" / "credentials"
    count, where = _key_value_file(aws, re.compile(r"^aws_secret_access_key\s*=\s*(?P<value>.*)$"), "AWS", lambda _match, section: section)
    add(aws, "AWS secret key(s)", count, where)
    credentials = home / ".git-credentials"
    lines = [line for line in _lines(credentials) if "://" in line and "@" in line]
    add(credentials, "git password(s) or token(s)", len(lines), [re.sub(r"^[a-z+]+://[^@]*@", "", line).split("/")[0] for line in lines])
    netrc = home / ".netrc"
    text = "\n".join(_lines(netrc))
    add(netrc, "netrc password(s)", len(re.findall(r"\bpassword\s+\S+", text)), re.findall(r"\bmachine\s+(\S+)", text))
    gh = home / ".config" / "gh" / "hosts.yml"
    count, where = _key_value_file(gh, re.compile(r"^oauth_token:\s*(?P<value>.*)$"), "gh")
    add(gh, "GitHub CLI token(s)", count)
    for cargo in (home / ".cargo" / "credentials.toml", home / ".cargo" / "credentials"):
        count, _where = _key_value_file(cargo, re.compile(r"^token\s*=\s*(?P<value>.*)$"), "cargo")
        add(cargo, "crates.io token(s)", count)
    gem = home / ".gem" / "credentials"
    count, _where = _key_value_file(gem, re.compile(r"^:?[a-z_]*api_key:\s*(?P<value>.*)$"), "gem")
    add(gem, "RubyGems key(s)", count)
    kube = Path(env["KUBECONFIG"].split(os.pathsep)[0]) if env.get("KUBECONFIG") else home / ".kube" / "config"
    count, _where = _key_value_file(kube, re.compile(r"^-?\s*(token|client-key-data|password):\s*(?P<value>.*)$"), "kube")
    add(kube, "Kubernetes credential(s)", count)

    def json_file(path, what, count_values):
        try:
            if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                return
            data = json.loads(_read(path))
        except (OSError, ValueError):
            return
        count, where = count_values(data)
        add(path, what, count, where)

    def docker(data):
        auths = data.get("auths") if isinstance(data, dict) and isinstance(data.get("auths"), dict) else {}
        hosts = [host for host, entry in auths.items() if isinstance(entry, dict) and (entry.get("auth") or entry.get("identitytoken"))]
        return len(hosts), hosts

    def single(key):
        return lambda data: (1 if isinstance(data, dict) and isinstance(data.get(key), str) and data[key] else 0, [])

    json_file(home / ".docker" / "config.json", "Docker registry login(s)", docker)
    for vercel in (home / "Library" / "Application Support" / "com.vercel.cli" / "auth.json", home / ".local" / "share" / "com.vercel.cli" / "auth.json"):
        json_file(vercel, "Vercel token(s)", single("token"))
    json_file(home / ".config" / "gcloud" / "application_default_credentials.json", "Google Cloud credential(s)",
              lambda data: (1 if isinstance(data, dict) and (data.get("refresh_token") or data.get("private_key")) else 0, []))
    json_file(home / ".terraform.d" / "credentials.tfrc.json", "Terraform token(s)",
              lambda data: (len(data.get("credentials") or {}) if isinstance(data, dict) and isinstance(data.get("credentials"), dict) else 0, list((data.get("credentials") or {}) if isinstance(data, dict) and isinstance(data.get("credentials"), dict) else [])))
    return exposures


def known_token(line):
    """The provider name when ``line`` holds a token of a known format (not a placeholder), else None."""
    if not rules_secrets._SECRET_HINT.search(line):
        return None
    for rule_id, pattern in rules_secrets._SECRET_PATTERNS:
        match = pattern.search(line)
        if match and not rules_secrets._looks_like_placeholder(match.group(0)):
            return _PROVIDERS[rule_id]
    return None


_ASSIGNMENT = re.compile(r"^\s*(?:export\s+|set\s+-gx\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[=\s]\s*(.*)$")


def _shell_files(roots, display):
    exposures = []
    for root in roots:
        for name in persistence.SHELL_FILES:
            path = root / name
            notes = []
            for number, line in enumerate(_lines(path), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                provider = known_token(stripped)
                if provider:
                    notes.append(("CRED004", "{} line {} holds a {} in plain text.".format(name, number, provider), number))
                    continue
                match = _ASSIGNMENT.match(stripped)
                if match and _SECRET_NAME.search(match.group(1)):
                    value = match.group(2).strip().strip("\"'")
                    if len(value) >= 16 and not _REFERENCE.match(value) and not re.search(r"[$`(]", value):
                        notes.append(("CRED001", "{} line {} sets {} to a value written in the file.".format(name, number, match.group(1)), number))
            if notes:
                exposures.append(Exposure("secrets in " + name, path, notes))
    return exposures


_ENV_FILE = re.compile(r"^\.env(\.[A-Za-z0-9_-]+)?$")
_ENV_TEMPLATE = re.compile(r"(?i)\.(example|sample|template|dist|defaults?)$")


def env_files(directory, display):
    """Exposures for .env files at the top of ``directory``: secret-looking keys with values (names only)."""
    exposures = []
    try:
        candidates = sorted(path for path in directory.iterdir() if path.is_file() and _ENV_FILE.match(path.name) and not _ENV_TEMPLATE.search(path.name))
    except OSError:
        return exposures
    for path in candidates:
        names, tokens = [], 0
        for line in _lines(path):
            match = _ASSIGNMENT.match(line.strip())
            if not match or line.strip().startswith("#"):
                continue
            value = match.group(2).strip().strip("\"'")
            if known_token(line):
                tokens += 1
                names.append(match.group(1))
            elif value and _SECRET_NAME.search(match.group(1)) and not _REFERENCE.match(value):
                names.append(match.group(1))
        if names:
            listed = ", ".join(names[:6]) + (", ..." if len(names) > 6 else "")
            message = "{} secret-looking value(s) in {}: {}{}.".format(len(names), display(path), listed, " ({} of a known token format)".format(tokens) if tokens else "")
            exposures.append(Exposure("{} in {}".format(path.name, path.parent.name), path, [("CRED001", message, 1)] + _permission_note([path], path.name, display)))
    return exposures


# Paths whose presence means there may be something to report (checked before reading anything).
CANDIDATES = (".ssh", ".near-credentials", ".config/solana", ".npmrc", ".pypirc", ".aws/credentials", ".git-credentials", ".netrc",
              ".config/gh/hosts.yml", ".cargo/credentials.toml", ".cargo/credentials", ".gem/credentials", ".kube/config", ".docker/config.json",
              "Library/Application Support/com.vercel.cli/auth.json", ".local/share/com.vercel.cli/auth.json",
              ".config/gcloud/application_default_credentials.json", ".terraform.d/credentials.tfrc.json") + persistence.SHELL_FILES


def present(home, env):
    """True when any file aeppo checks for credentials exists under ``home``."""
    home = Path(home)
    return any((home / relative).exists() for relative in CANDIDATES) or bool(env.get("AWS_SHARED_CREDENTIALS_FILE") or env.get("KUBECONFIG"))


def scan(home, env, display=str):
    """Every Exposure under ``home``. Reads files; returns no secret values."""
    home = Path(home)
    exposures = _ssh(home, display) + _near(home, display) + _solana(home, display) + _token_files(home, env, display)
    roots = [home] + ([Path(env["ZDOTDIR"])] if env.get("ZDOTDIR") and Path(env["ZDOTDIR"]) != home else [])
    return exposures + _shell_files(roots, display)
