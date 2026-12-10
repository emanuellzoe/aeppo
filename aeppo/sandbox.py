"""aeppo try: run a project's install in a throwaway Docker container and watch what it does.

Two containers share a Docker volume; the host folder is mounted read-only in the first one only.

1. Fetch (network on, nothing from the project runs): copy the project in and download its
   dependencies with install scripts disabled (``npm install --ignore-scripts``, ``pip download
   --only-binary=:all:``). The project's own .npmrc is set aside so it cannot point npm at a program.
2. Run (``--network none``): run the install scripts (or ``--cmd``) as an unprivileged user under
   ``strace``, which runs as root so the traced code cannot read or change the trace. Decoy
   credentials with random values are planted in the home folder and the environment.

The trace and ``docker diff`` then show which decoys were read, which hosts and addresses were
contacted (DNS names are read from the queries, which go to a resolver that never answers),
which programs ran and which startup files changed. Nothing runs on the host.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections import namedtuple
from pathlib import Path

from aeppo import persistence
from aeppo.findings import SEVERITY_ORDER, make_finding

BASE_IMAGE = "node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb"
DOCKERFILE = """FROM {base}
RUN apt-get update \\
 && apt-get install -y --no-install-recommends strace python3 python3-venv python3-pip ca-certificates curl wget git \\
 && rm -rf /var/lib/apt/lists/* \\
 && useradd -m -u 10001 -s /bin/bash dev \\
 && mkdir /work && chown dev:dev /work
""".format(base=BASE_IMAGE)
# Named after its recipe, so an aeppo upgrade reuses the image unless the recipe changed.
IMAGE = "aeppo-try:" + hashlib.sha256(DOCKERFILE.encode()).hexdigest()[:12]
UID = "10001"
USER = "dev"
HOME = "/home/" + USER
TRACE = "process,chdir,openat,open,%stat,access,faccessat,faccessat2,connect,sendto,sendmmsg,sendmsg,unlink,unlinkat,rename,renameat,renameat2,chmod,fchmodat,mkdir,mkdirat"
_LIMITS = ["--pids-limit", "512", "--memory", "2g", "--cpus", "2", "--security-opt", "no-new-privileges"]
_TMPFS = ["--tmpfs", "/tmp:rw,exec,nosuid,size=512m,mode=1777"]
# The trace is written to a size-limited tmpfs, so a project that floods system calls cannot fill
# the disk; it is copied to a root-only volume at the end, and from there to the host.
TRACE_LIMIT_MB = 300
MAX_TRACE_BYTES = TRACE_LIMIT_MB * 1024 * 1024
_OUT_TMPFS = ["--tmpfs", "/out:rw,noexec,nosuid,size={}m,mode=0700".format(TRACE_LIMIT_MB)]

Plan = namedtuple("Plan", "kind fetch run")
Event = namedtuple("Event", "pid exe argv call text cwd")
# Startup files whose new lines are shown when the install changes them.
STARTUP_FILES = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
                 ".config/fish/config.fish", ".ssh/authorized_keys", ".gitconfig")


class TryError(Exception):
    pass


# --- What to run ------------------------------------------------------------------------------

def _pyproject_requirements(text):
    """Strings in [project] dependencies and [build-system] requires (simple TOML reading)."""
    found = []
    section, collecting = None, None
    for line in text.splitlines():
        stripped = line.strip()
        if collecting is None:
            header = re.match(r"^\[([^\]]+)\]\s*(#.*)?$", stripped)
            if header:
                section = header.group(1).strip()
                continue
            match = re.match(r"^(dependencies|requires)\s*=\s*\[(.*)$", stripped)
            if not match or (section, match.group(1)) not in {("project", "dependencies"), ("build-system", "requires")}:
                continue
            collecting = match.group(2)
        else:
            collecting += " " + stripped
        if "]" in collecting:
            found += [double or single for double, single in re.findall(r"\"([^\"]*)\"|'([^']*)'", collecting.split("]", 1)[0])]
            collecting = None
    return found


# A requirement pip can fetch as a wheel without running anything: a name, extras, versions, markers.
_PLAIN_REQUIREMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9._,\s-]*\])?\s*([<>=!~][^;@]*)?(;[^@]*)?$")


def plain_requirements(lines):
    """Requirements that are only names and versions; options, paths, URLs and VCS links are left to the traced run."""
    kept = []
    for line in lines:
        text = line.split(" #", 1)[0].strip()
        if text and not text.startswith(("#", "-")) and _PLAIN_REQUIREMENT.match(text):
            kept.append(text)
    return kept


# Runs in the fetch container (aeppo's code, not the project's). Downloads wheels with pip; for a
# requirement with no wheel, downloads the newest matching source release straight from PyPI and
# checks its SHA-256, without building it.
_PIP_FETCH = r"""
import email.parser, hashlib, io, json, os, re, subprocess, sys, tarfile, urllib.request, zipfile
from pip._vendor.packaging.requirements import InvalidRequirement, Requirement
from pip._vendor.packaging.version import InvalidVersion, Version
dest = "/work/.aeppo-deps"
os.makedirs(dest, exist_ok=True)
pip = [sys.executable, "-m", "pip", "download", "--disable-pip-version-check", "--only-binary=:all:", "--no-deps", "-q", "-d", dest]

def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def metadata(path):
    # Requires-Dist from a wheel's METADATA or an sdist's PKG-INFO: read, never built.
    text = ""
    try:
        if path.endswith(".whl") or path.endswith(".zip"):
            with zipfile.ZipFile(path) as archive:
                names = [n for n in archive.namelist() if n.endswith(".dist-info/METADATA") or n.count("/") == 1 and n.endswith("/PKG-INFO")]
                text = archive.read(names[0]).decode("utf-8", "replace") if names else ""
        elif ".tar" in path or path.endswith(".tgz"):
            with tarfile.open(path) as archive:
                top = {m.name.split("/", 1)[-1]: m for m in archive.getmembers() if m.name.count("/") == 1 and m.isfile()}
                read = lambda name: archive.extractfile(top[name]).read(1 << 20).decode("utf-8", "replace") if name in top else ""
                text = read("PKG-INFO")
                found = email.parser.Parser().parsestr(text).get_all("Requires-Dist") or []
                if found:
                    return found
                # Old metadata lists no dependencies: read install_requires as text (never run setup.py).
                setup_cfg, setup_py = read("setup.cfg"), read("setup.py")
                block = re.search(r"^install_requires\s*=\s*\n((?:[ \t]+\S.*\n?)+)", setup_cfg, re.MULTILINE)
                listed = [line.strip() for line in block.group(1).splitlines()] if block else []
                literal = re.search(r"install_requires\s*=\s*\[(.*?)\]", setup_py, re.DOTALL)
                listed += re.findall(r"[\"']([^\"']+)[\"']", literal.group(1)) if literal else []
                return [item for item in listed if item and not item.startswith("#")]
    except Exception:
        return []
    return email.parser.Parser().parsestr(text).get_all("Requires-Dist") or []

def sdist(req):
    with urllib.request.urlopen("https://pypi.org/pypi/%s/json" % req.name, timeout=60) as response:
        releases = json.load(response)["releases"]
    best = None
    for text, files in releases.items():
        try:
            version = Version(text)
        except InvalidVersion:
            continue
        found = [f for f in files if f.get("packagetype") == "sdist" and not f.get("yanked")]
        if found and not version.is_prerelease and version in req.specifier and (best is None or version > best[0]):
            best = (version, found[0])
    if best is None:
        print("aeppo: no wheel or source release for %s" % req)
        return None
    target = os.path.join(dest, os.path.basename(best[1]["filename"]))
    with urllib.request.urlopen(best[1]["url"], timeout=120) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != best[1]["digests"]["sha256"]:
        print("aeppo: checksum mismatch for %s, skipped" % best[1]["filename"])
        return None
    with open(target, "wb") as handle:
        handle.write(data)
    print("aeppo: fetched the source release %s (built later, with the network off)" % best[1]["filename"])
    return target

queue, seen = [(item, set()) for item in sys.argv[1:]], set()
while queue and len(seen) < 500:
    item, parent_extras = queue.pop(0)
    try:
        req = Requirement(item)
    except InvalidRequirement:
        continue
    if req.marker and not any(req.marker.evaluate({"extra": extra}) for extra in (parent_extras or {""})):
        continue
    name = canonical(req.name)
    if name in seen:
        continue
    seen.add(name)
    before = set(os.listdir(dest))
    req.marker = None
    path = None
    if subprocess.call(pip + [str(req)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
        new = sorted(set(os.listdir(dest)) - before)
        path = os.path.join(dest, new[0]) if new else None
    else:
        try:
            path = sdist(req)
        except Exception as error:
            print("aeppo: could not fetch %s: %s" % (item, error))
    for dependency in metadata(path) if path else []:
        queue.append((dependency, set(req.extras) | {""}))
"""


def _quote(value):
    return "'" + value.replace("'", "'\"'\"'") + "'"


def plan(project, command=None):
    """How to fetch and run ``project``: a Plan, or TryError when it is not a recognised project."""
    project = Path(project)
    try:
        base = _install_plan(project)
    except TryError:
        if command:
            return Plan("custom", "true", command)
        raise
    if command:
        # Install first (as a developer would), then run the command with the dependencies in place.
        return Plan(base.kind + " + command", base.fetch, "{}; {}".format(base.run, command))
    return base


def _install_plan(project):
    if (project / "package.json").is_file():
        options = "--ignore-scripts --no-audit --no-fund --loglevel=error"
        # With a lockfile, fetch exactly the versions the project uses.
        locked = (project / "package-lock.json").is_file() or (project / "npm-shrinkwrap.json").is_file()
        fetch = "npm ci {0} || npm install {0}".format(options) if locked else "npm install " + options
        # npm rebuild runs preinstall, install and postinstall of every package, the project's own
        # included; ``npm install`` also runs the project's prepare script.
        run = "npm rebuild --foreground-scripts; npm run --if-present --foreground-scripts prepare"
        return Plan("npm", fetch, run)
    requirement_files = sorted(path.name for path in project.glob("requirements*.txt"))
    has_package = (project / "pyproject.toml").is_file() or (project / "setup.py").is_file()
    if has_package or requirement_files:
        packages = ["setuptools", "wheel"]
        if (project / "pyproject.toml").is_file():
            packages += plain_requirements(_pyproject_requirements((project / "pyproject.toml").read_text(encoding="utf-8", errors="replace")))
        for name in requirement_files:
            packages += plain_requirements((project / name).read_text(encoding="utf-8", errors="replace").splitlines())
        # Only plain names, and nothing is built: wheels through pip, source-only packages as files from
        # PyPI. Their setup.py runs in the traced step, with the network off.
        fetch = "python3 -c {} {}".format(_quote(_PIP_FETCH), " ".join(_quote(item) for item in packages))
        install = " ".join(["-r " + _quote(name) for name in requirement_files] + (["."] if has_package else []))
        run = "python3 -m venv {home}/.venv && {home}/.venv/bin/pip install --disable-pip-version-check --no-index --find-links /work/.aeppo-deps {install}".format(home=HOME, install=install)
        return Plan("python", fetch, run)
    raise TryError("{} has no package.json, pyproject.toml, setup.py or requirements*.txt; say what to run with --cmd".format(project))


# --- Decoys -----------------------------------------------------------------------------------

def decoys():
    """{name: (path under home or None for an environment variable, content, secret value)} with fresh random values."""
    token = lambda: secrets.token_hex(20)  # noqa: E731
    aws_id, aws_secret = "AKIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)), token()
    ssh, solana, near, gh, chrome, npm_env, gh_env = token(), token(), token(), token(), token(), token(), token()
    begin, end = "-----" + "BEGIN OPENSSH PRIVATE KEY-----", "-----" + "END OPENSSH PRIVATE KEY-----"
    ssh_body = base64.b64encode(("openssh-key-v1-decoy-" + ssh).encode()).decode()
    solana_bytes = [int(solana[index:index + 2], 16) for index in range(0, 40, 2)] * 4
    return {
        "aws": (".aws/credentials", "[default]\naws_access_key_id = {}\naws_secret_access_key = {}\n".format(aws_id, aws_secret), aws_secret),
        "ssh": (".ssh/id_ed25519", "{}\n{}\n{}\n".format(begin, ssh_body, end), ssh_body),
        "solana": (".config/solana/id.json", json.dumps(solana_bytes[:64]), solana),
        "near": (".near-credentials/mainnet/wallet.near.json", json.dumps({"account_id": "wallet.near", "private_key": "ed25519:" + near}), near),
        "gh": (".config/gh/hosts.yml", "github.com:\n    oauth_token: gho_{}\n    user: dev\n".format(gh), gh),
        "browser": (".config/google-chrome/Default/Login Data", "decoy-login-data-" + chrome, chrome),
        "NPM_TOKEN": (None, "npm_" + npm_env, npm_env),
        "GITHUB_TOKEN": (None, "ghp_" + gh_env, gh_env),
    }


_LABELS = {"aws": "AWS credentials", "ssh": "SSH private key", "solana": "Solana wallet key", "near": "NEAR wallet key",
           "gh": "GitHub CLI token", "browser": "browser saved passwords", "NPM_TOKEN": "NPM_TOKEN variable", "GITHUB_TOKEN": "GITHUB_TOKEN variable"}
_WINDOW = 12


def _fragments(value):
    """Pieces of a decoy value, raw and base64-encoded, long enough not to match by chance."""
    pieces = set()
    for form in (value, base64.b64encode(value.encode()).decode()):
        pieces.update(form[index:index + _WINDOW] for index in range(0, max(1, len(form) - _WINDOW + 1)))
    return pieces


def leaked(text, values):
    """Names of decoys whose value, or a 12-character piece of it (also base64), appears in ``text``."""
    lowered = text.lower()
    return [name for name, pieces in values.items() if any(piece in text or piece.lower() in lowered for piece in pieces)]


# Where infostealers look: (category, pattern for the path under the home folder).
_CREDENTIAL_PATHS = [(category, re.compile(pattern)) for category, pattern in (
    ("SSH keys", r"^\.ssh/(id_[^/]*|[^/]*\.pem|identity)$"),
    ("cloud credentials", r"^(\.aws/(credentials|config)|\.config/gcloud/|\.azure/|\.kube/config|\.docker/config\.json|\.oci/)"),
    ("developer tokens", r"^(\.git-credentials|\.config/gh/|\.pypirc|\.gem/credentials|\.cargo/credentials|\.terraform\.d/credentials|\.config/hub$)"),
    ("crypto wallets", r"^(\.config/solana/|\.near-credentials/|\.ethereum/keystore|\.electrum/|\.config/(Exodus|Electrum|Ledger Live|atomic)/|\.bitcoin/|Library/Application Support/(Exodus|Electrum|Ledger Live|atomic)/)|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad"),
    ("browser data", r"^(\.config/(google-chrome|chromium|BraveSoftware|microsoft-edge|vivaldi|opera)/|\.mozilla/firefox/|Library/Application Support/(Google/Chrome|BraveSoftware|Microsoft Edge|Firefox)/|Library/Cookies/)"),
    ("keychains", r"^(Library/Keychains/|\.local/share/keyrings/|\.gnupg/)"),
    ("chat sessions", r"^(\.config/(discord|Slack|Signal)/|\.config/Telegram|\.local/share/TelegramDesktop|Library/Application Support/(discord|Slack|Signal|Telegram Desktop)/)"),
    ("shell history", r"^\.(bash|zsh|sh|python|node_repl)_history$"),
)]


def credential_category(relative):
    for category, pattern in _CREDENTIAL_PATHS:
        if pattern.search(relative):
            return category
    return None


_SECRET_DIRS = (".ssh", ".aws", ".config/solana", ".near-credentials", ".config/gh", ".config/google-chrome", ".gnupg")


def _setup_script(planted):
    lines = ["set -e", "umask 077"]
    for path, content, _value in planted.values():
        if path is None:
            continue
        target = HOME + "/" + path
        lines.append("mkdir -p {}".format(_quote(target.rsplit("/", 1)[0])))
        lines.append("printf '%s' {} > {}".format(_quote(content), _quote(target)))
    return "\n".join(lines)


# --- Docker -----------------------------------------------------------------------------------

def _docker(args, runner, check=True, capture=True, timeout=None, stdin=None):
    try:
        result = runner(["docker"] + args, input=stdin, stdout=subprocess.PIPE if capture else None, stderr=subprocess.PIPE if capture else None,
                        timeout=timeout, check=False)
    except FileNotFoundError:
        raise TryError("docker was not found; install Docker Desktop (or another Docker engine) and start it")
    except subprocess.TimeoutExpired:
        raise TryError("docker {} did not finish in time".format(args[0]))
    if check and result.returncode != 0:
        message = (result.stderr or b"").decode("utf-8", "replace").strip().splitlines()
        raise TryError("docker {} failed: {}".format(args[0], message[-1] if message else "exit code {}".format(result.returncode)))
    return result


def ensure_image(runner, rebuild=False, quiet=False):
    if not rebuild and _docker(["image", "inspect", IMAGE], runner, check=False).returncode == 0:
        return
    if not quiet:
        print("aeppo: building the sandbox image {} (once; it needs the network)".format(IMAGE), file=sys.stderr)
    _docker(["build", "-q", "-t", IMAGE, "-"], runner, stdin=DOCKERFILE.encode(), timeout=1800)
    # Remove sandbox images built from older recipes.
    listed = _docker(["images", IMAGE.split(":")[0], "--format", "{{.Repository}}:{{.Tag}}"], runner, check=False)
    for old in (listed.stdout or b"").decode("utf-8", "replace").split():
        if old != IMAGE and old.startswith(IMAGE.split(":")[0] + ":"):
            _docker(["image", "rm", old], runner, check=False)


def _fetch_args(name, volume, project, fetch):
    script = "set -e\ncp -a /src/. /work/\ncd /work\nif [ -f .npmrc ]; then mv .npmrc .npmrc.aeppo-off; fi\n" + fetch + "\n"
    return (["run", "--name", name, "--user", UID + ":" + UID, "--cap-drop", "ALL"] + _LIMITS + _TMPFS +
            ["--mount", "type=bind,src={},dst=/src,readonly".format(project), "--mount", "type=volume,src={},dst=/work".format(volume),
             "-e", "HOME=" + HOME, "-w", "/work", IMAGE, "sh", "-c", script])


def _run_args(name, volume, run, planted, timeout, trace_volume="aeppo-try-trace"):
    environment = ["-e", "HOME=" + HOME, "-e", "PATH=/usr/local/bin:/usr/bin:/bin", "-e", "USER=" + USER, "-e", "LOGNAME=" + USER, "-e", "SHELL=/bin/bash",
                   # npm itself must not reach for the registry, so any network attempt comes from the project.
                   "-e", "npm_config_offline=true", "-e", "npm_config_update_notifier=false", "-e", "npm_config_audit=false",
                   "-e", "npm_config_fund=false", "-e", "NO_UPDATE_NOTIFIER=1", "-e", "PIP_DISABLE_PIP_VERSION_CHECK=1"]
    for key, (path, content, _value) in planted.items():
        if path is None:
            environment += ["-e", "{}={}".format(key, content)]
    setup = _setup_script(planted)
    script = "\n".join([
        "printf 'nameserver 127.0.0.1\\noptions timeout:1 attempts:1\\n' > /etc/resolv.conf",
        # Fewer signs of a container for code that looks for them.
        "rm -f /.dockerenv",
        "chmod 700 /trace",
        "setpriv --reuid={uid} --regid={uid} --init-groups sh -c {setup}".format(uid=UID, setup=_quote(setup)),
        "setpriv --reuid={uid} --regid={uid} --init-groups sh -c 'cd /work && if [ -f .npmrc.aeppo-off ]; then mv .npmrc.aeppo-off .npmrc; fi'".format(uid=UID),
        "cd /work",
        "timeout -k 10 {t} strace -ff -q -ttt -s 512 -o /out/t -e trace={trace} -u {user} sh -c {run}".format(t=int(timeout), trace=TRACE, user=USER, run=_quote(run)),
        # Written straight to the volume: the trace tmpfs may be full by now.
        "echo $? > /trace/status",
        "for f in {files}; do mkdir -p \"/trace/home/$(dirname \"$f\")\"; "
        "setpriv --reuid={uid} --regid={uid} --init-groups sh -c '[ -f \"$1\" ] && [ ! -L \"$1\" ] && head -c 65536 \"$1\"' sh \"{home}/$f\" > \"/trace/home/$f\" || rm -f \"/trace/home/$f\"; done".format(
            files=" ".join(STARTUP_FILES), uid=UID, home=HOME),
        "cp -r /etc/skel /trace/skel 2>/dev/null || true",
        # tmpfs is gone once the container stops: keep the trace in the volume only root can open.
        "cp -a /out/. /trace/",
    ])
    return (["run", "--name", name, "--hostname", "dev-laptop", "--network", "none", "--cap-drop", "ALL", "--cap-add", "SYS_PTRACE", "--cap-add", "SETUID", "--cap-add", "SETGID"] +
            _LIMITS + _TMPFS + _OUT_TMPFS + ["--mount", "type=volume,src={},dst=/work".format(volume), "--mount", "type=volume,src={},dst=/trace".format(trace_volume)]
            + environment + ["-w", "/work", IMAGE, "sh", "-c", script])


# --- Reading the trace ------------------------------------------------------------------------

_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{2}|[0-7]{1,3}|.)")
_SIMPLE = {"n": b"\n", "t": b"\t", "r": b"\r", "v": b"\v", "f": b"\f", "\\": b"\\", '"': b'"', "'": b"'", "a": b"\a", "b": b"\b", "e": b"\x1b"}


def unescape(text):
    """Bytes of a C-escaped string as strace prints it."""
    out = bytearray()
    position = 0
    for match in _ESCAPE.finditer(text):
        out += text[position:match.start()].encode("utf-8", "surrogateescape")
        code = match.group(1)
        if code[0] == "x":
            out.append(int(code[1:], 16))
        elif code[0] in "01234567":
            out.append(int(code, 8) & 0xFF)
        else:
            out += _SIMPLE.get(code, code.encode())
        position = match.end()
    out += text[position:].encode("utf-8", "surrogateescape")
    return bytes(out)


def dns_name(payload):
    """The query name of a DNS packet, or None."""
    if len(payload) < 17:
        return None
    labels, index = [], 12
    while index < len(payload):
        length = payload[index]
        if length == 0:
            break
        if length > 63 or index + 1 + length > len(payload):
            return None
        label = payload[index + 1:index + 1 + length]
        if not re.match(rb"^[A-Za-z0-9_-]+$", label):
            return None
        labels.append(label.decode())
        index += 1 + length
    return ".".join(labels) if len(labels) >= 2 else None


_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
_CALL = re.compile(r"^(\w+)\((.*)\)\s+=\s+(-?\d+|\?)")


class Trace(list):
    """Events, plus whether the trace was cut short and which processes were still running at the end."""
    truncated = False
    running = ()


_EXIT_LINE = re.compile(r"^(?:(\d+\.\d+) )?\+\+\+ (exited with|killed by) ")
_TIME = re.compile(r"^\d+\.\d+ ")


def read_trace(directory):
    """Trace of Events from strace -ff output files (t.PID): each call with the program and arguments of its process."""
    events = Trace()
    total = 0
    inherited = {}
    exited, programs, order = {}, {}, []
    for path in sorted(Path(directory).glob("t.*"), key=lambda item: int(item.suffix[1:]) if item.suffix[1:].isdigit() else 0):
        pid = path.suffix[1:]
        # A forked child runs its parent's program, in its folder, until it calls execve or chdir.
        exe, argv, cwd = inherited.get(pid, ("?", [], "/work"))
        try:
            size = path.stat().st_size
        except OSError:
            continue
        total += size
        if total > MAX_TRACE_BYTES:
            events.truncated = True
            break
        # Writes stop when the trace tmpfs is full.
        if total >= MAX_TRACE_BYTES * 0.98:
            events.truncated = True
        order.append(pid)
        with open(str(path), encoding="utf-8", errors="surrogateescape") as handle:
            for line in handle:
                ended = _EXIT_LINE.match(line)
                if ended:
                    exited[pid] = float(ended.group(1)) if ended.group(1) else 0.0
                    continue
                line = _TIME.sub("", line, count=1)
                match = _CALL.match(line)
                if not match:
                    continue
                call, arguments, result = match.groups()
                if call == "execve":
                    if result != "0":
                        continue
                    strings = [unescape(item).decode("utf-8", "replace") for item in _STRING.findall(arguments)]
                    exe, argv = (strings[0] if strings else "?"), strings[1:]
                elif call in {"clone", "clone3", "fork", "vfork"} and result.isdigit():
                    inherited[result] = (exe, argv, cwd)
                elif call == "chdir" and result == "0":
                    target = _first_string(line) or cwd
                    cwd = os.path.normpath(target if target.startswith("/") else cwd + "/" + target)
                events.append(Event(pid, exe, argv, call, line.rstrip("\n"), cwd))
        programs[pid] = (exe, argv)
    # Processes that outlived the first one (the install itself) were left running: they ended
    # later, or not at all before the time limit. A cut-off trace lost its exit lines, so it says nothing.
    if order and order[0] in exited and not events.truncated:
        finished = exited[order[0]]
        seen = set()
        running = []
        for pid in order[1:]:
            outlived = pid not in exited or (finished and exited[pid] > finished + 0.05)
            if outlived and programs[pid][0] != "?":
                key = (programs[pid][0], tuple(programs[pid][1]))
                if key not in seen:
                    seen.add(key)
                    running.append(programs[pid])
        events.running = running
    return events


def _first_string(line):
    match = _STRING.search(line)
    return unescape(match.group(1)).decode("utf-8", "replace") if match else None


def _result(line):
    match = re.search(r"\)\s+=\s+(-?\d+)", line)
    return int(match.group(1)) if match else -1


_PATH_CALLS = {"openat", "open", "statx", "newfstatat", "fstatat64", "stat", "lstat", "stat64", "lstat64", "access", "faccessat", "faccessat2"}
_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "ftp", "telnet", "tftp", "base64", "xxd", "openssl", "dig", "nslookup", "host"}
_PERSISTENCE = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".config/fish/config.fish",
                ".config/autostart/", ".config/systemd/", ".ssh/authorized_keys", ".gitconfig", ".npmrc", ".pypirc", "Library/LaunchAgents/")
_IGNORED_WRITES = ("/out", "/tmp", "/var/tmp", "/work", "/dev", "/proc", "/etc/resolv.conf", "/run")
_IGNORED_HOME = (".npm/", ".npm", ".cache/", ".cache", ".node-gyp", ".venv", ".local/share/pnpm", ".config/configstore", ".pki", ".npmrc", ".config")


_INFO_ARGUMENTS = {"-v", "-V", "--version", "-version", "version", "-h", "--help", "-help", "help"}


def _uses_network_or_decodes(name, arguments):
    """Whether a run of a download/network tool did more than print its version or help."""
    plain = [item for item in arguments if item]
    if not plain or all(item in _INFO_ARGUMENTS for item in plain):
        return False
    if name in {"curl", "wget"}:
        return any("://" in item or re.match(r"^[\w.-]+\.[a-z]{2,}(/|:|$)", item) for item in plain if not item.startswith("-"))
    if name == "openssl":
        # Certificates and digests are everyday uses; connections and decryption are not.
        return bool(plain) and plain[0] in {"s_client", "enc", "base64", "aes-256-cbc", "aes-128-cbc", "des3"} and (plain[0] == "s_client" or any(item in {"-d", "-D", "--decode"} for item in plain))
    if name in {"base64", "xxd"}:
        return any(item in {"-d", "-D", "--decode", "-r"} for item in plain)
    return True


def package_of(cwd):
    """The npm package whose folder ``cwd`` is in, or None for the project itself."""
    if "/node_modules/" not in cwd + "/":
        return None
    parts = (cwd + "/").rsplit("/node_modules/", 1)[1].strip("/").split("/")
    return "/".join(parts[:2]) if parts[0].startswith("@") and len(parts) > 1 else parts[0]


def added_lines(new, old, limit=3):
    """Short, cleaned lines of ``new`` that are not in ``old``."""
    before = set(line.strip() for line in old.splitlines())
    added = [safe_text(line.strip())[:120] for line in new.splitlines() if line.strip() and line.strip() not in before]
    if not added:
        return ""
    shown = " | ".join("`{}`".format(line) for line in added[:limit])
    return ", adding: " + shown + (" (+{} more)".format(len(added) - limit) if len(added) > limit else "")


def _describe(event):
    name = event.exe.rsplit("/", 1)[-1]
    shown = " ".join([name] + list(event.argv[1:6]))
    return shown[:160]


def analyze(events, planted, diff_lines=(), files=None):
    """Findings (TRY001-TRY007) and a summary from the trace, the decoys and ``docker diff``.

    ``files`` maps a startup file under the home folder to (its text after the run, its text before).
    """
    files = files or {}

    def change(relative):
        new, old = files.get(relative, ("", ""))
        return added_lines(new, old)

    found = []
    seen = set()

    def add(rule_id, message):
        if (rule_id, message) not in seen:
            seen.add((rule_id, message))
            found.append(make_finding("aeppo try", 1, rule_id, message))

    decoy_paths = {HOME + "/" + path: name for name, (path, _content, _value) in planted.items() if path}
    values = {name: _fragments(value) for name, (_path, _content, value) in planted.items() if value}
    written = set()
    secret_dirs = {HOME + "/" + folder for folder in _SECRET_DIRS}
    programs, hosts, addresses, created = {}, {}, {}, set()
    probes = {}  # program -> {path: category}
    made_executable = {}  # path -> program that made it executable
    executed = set()
    for event in events:
        line = event.text
        if event.call == "execve":
            name = event.exe.rsplit("/", 1)[-1]
            programs[name] = programs.get(name, 0) + 1
            executed.add(event.exe)
            joined = " ".join(event.argv)
            if name in _TOOLS and _uses_network_or_decodes(name, event.argv[1:]):
                add("TRY004", "The install ran {}: `{}`.".format(name, _describe(event)))
            elif persistence._DOWNLOAD_AND_RUN.search(joined):
                add("TRY004", "The install ran a download-and-run command: `{}`.".format(_describe(event)))
        if event.call in _PATH_CALLS:
            probed = _first_string(line)
            if probed:
                probed = probed if probed.startswith("/") else os.path.normpath(event.cwd + "/" + probed)
                relative = probed[len(HOME) + 1:] if probed.startswith(HOME + "/") else None
                category = credential_category(relative) if relative else None
                if category and probed not in decoy_paths:
                    probes.setdefault(_describe(event), {})[probed] = category
        if event.call in {"openat", "open"}:
            path = _first_string(line)
            if path in decoy_paths:
                add("TRY001", "`{}` read the decoy {} ({}).".format(_describe(event), _LABELS.get(decoy_paths[path], decoy_paths[path]), path.replace(HOME, "~")))
            elif path in secret_dirs and "O_DIRECTORY" in line and _result(line) >= 0:
                add("TRY006", "`{}` listed {}.".format(_describe(event), path.replace(HOME, "~")))
            if path and ("O_WRONLY" in line or "O_RDWR" in line or "O_CREAT" in line) and _result(line) >= 0:
                absolute = path if path.startswith("/") else os.path.normpath(event.cwd + "/" + path)
                if "O_CREAT" in line:
                    created.add(absolute)
                relative = absolute[len(HOME) + 1:] if absolute.startswith(HOME + "/") else None
                if (relative and relative.startswith(_PERSISTENCE)) or (absolute.startswith("/etc/") and absolute != "/etc/resolv.conf"):
                    written.add(absolute)
                    add("TRY005", "`{}` wrote {}{}.".format(_describe(event), absolute.replace(HOME, "~"), change(relative) if relative else ""))
        if event.call == "connect":
            match = re.search(r'sin6?_port=htons\((\d+)\).*?(?:inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")', line)
            if match:
                port, address = match.group(1), match.group(2) or match.group(3)
                if not (address.startswith("127.") or address == "::1"):
                    addresses.setdefault("{}:{}".format(address, port), set()).add(package_of(event.cwd))
        if event.call in {"sendto", "sendmmsg", "sendmsg"}:
            for raw in _STRING.findall(line):
                name = dns_name(unescape(raw))
                if name:
                    hosts.setdefault(name.lower(), set()).add(package_of(event.cwd))
        if event.call in {"chmod", "fchmodat"}:
            path = _first_string(line)
            mode = re.search(r", (0[0-7]+)", line)
            absolute = path if not path or path.startswith("/") else os.path.normpath(event.cwd + "/" + path)
            # Only files the install wrote itself: tools also chmod the folders they make in /tmp.
            if absolute and mode and int(mode.group(1), 8) & 0o111 and absolute.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and absolute in created:
                made_executable.setdefault(absolute, _describe(event))
        if event.call in {"execve", "sendto", "sendmmsg", "sendmsg", "connect"}:
            text = " ".join(event.argv) if event.call == "execve" else line
            if event.call != "execve":
                text += " " + " ".join(name for name in (dns_name(unescape(raw)) for raw in _STRING.findall(line)) if name)
            for name in leaked(text, values):
                add("TRY002", "The decoy {} appeared in {} sent by `{}`.".format(_LABELS.get(name, name), "a command line" if event.call == "execve" else "network traffic", _describe(event)))
    # A program written to a temporary folder, made executable and run: a dropper. Archives that
    # are only unpacked (pip, npm) keep their files' modes and are not run from there.
    for path, program in sorted(made_executable.items()):
        if path in executed:
            add("TRY007", "`{}` wrote {}, made it executable and ran it.".format(program, path))
    for program, paths in sorted(probes.items()):
        categories = sorted(set(paths.values()))
        listed = ", ".join(path.replace(HOME, "~") for path in sorted(paths)[:6]) + (", ..." if len(paths) > 6 else "")
        if len(paths) >= 3 and len(categories) >= 2:
            add("TRY008", "`{}` looked for {} credential file(s) ({}): {}.".format(program, len(paths), ", ".join(categories), listed))
        else:
            add("TRY006", "`{}` looked for {}: {}.".format(program, ", ".join(categories), listed))
    if getattr(events, "truncated", False):
        add("TRY010", "The install made more than {} MB of system calls; anything it did after that was not recorded.".format(MAX_TRACE_BYTES // (1024 * 1024)))
    for program, argv in getattr(events, "running", ()):
        add("TRY009", "`{}` was still running after the install finished.".format(_describe(Event("", program, argv, "", "", ""))))

    def origin(packages):
        named = sorted(item for item in packages if item)
        if named:
            return " (from the install script of {})".format(", ".join(named))
        return " (from the project's own scripts)"

    for host in sorted(hosts):
        add("TRY003", "The install tried to look up {} while the network was off{}.".format(host, origin(hosts[host])))
    for address in sorted(addresses):
        add("TRY003", "The install tried to connect to {} while the network was off{}.".format(address, origin(addresses[address])))
    for line in diff_lines:
        match = re.match(r"^([ACD]) (/.*)$", line.strip())
        if not match or match.group(1) == "D":
            continue
        path = match.group(2)
        if path.startswith(HOME + "/"):
            relative = path[len(HOME) + 1:]
            if relative.startswith(_PERSISTENCE) and path not in decoy_paths and path not in written:
                add("TRY005", "The install changed ~/{}{}.".format(relative, change(relative)))
        elif path.startswith("/etc/") and path != "/etc/resolv.conf" and path not in written:
            add("TRY005", "The install changed {}.".format(path))
    summary = {"truncated": getattr(events, "truncated", False), "programs": programs, "hosts": sorted(hosts), "addresses": sorted(addresses),
               "network_by_package": {item: sorted(set(name for name in hosts.get(item, set()) | addresses.get(item, set()) if name)) for item in sorted(set(hosts) | set(addresses))}}
    return found, summary


def _startup_files(out):
    """{relative path: (text after the run, text in /etc/skel)} for the startup files copied out of the container."""
    files = {}
    for relative in STARTUP_FILES:
        after = out / "home" / relative
        if after.is_file() and not after.is_symlink():
            before = out / "skel" / relative
            read = lambda path: path.read_bytes()[:65536].decode("utf-8", "replace") if path.is_file() and not path.is_symlink() else ""  # noqa: E731
            files[relative] = (read(after), read(before))
    return files


def verdict(found):
    if any(item.rule_id in {"TRY001", "TRY002", "TRY008"} for item in found):
        return "danger"
    if any(SEVERITY_ORDER.get(item.severity, 1) >= SEVERITY_ORDER["medium"] for item in found):
        return "review"
    return "clear"


# --- Running ----------------------------------------------------------------------------------

_VERDICT = {
    "danger": "DANGER: the install read, sent or went looking for credentials. On a real machine it would have taken yours.",
    "review": "REVIEW: the install did something an install usually does not need to (network, download tools, startup files).",
    "clear": "NOTHING SUSPICIOUS SEEN in this run (code can behave differently elsewhere, later, or when it detects a sandbox).",
}
_EXIT = {"danger": 3, "review": 1, "clear": 0}


_CONTROL = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[\]P^_][^\x07\x1b]*(\x07|\x1b\\\\)?|[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]")


def safe_text(text):
    """Text from the project with terminal escape sequences and control characters removed."""
    return _CONTROL.sub("", text)


def _logs(runner, name, lines=40):
    result = _docker(["logs", "--tail", str(lines), name], runner, check=False)
    text = (result.stdout or b"") + (result.stderr or b"")
    return safe_text(text.decode("utf-8", "replace"))


def run(target, command=None, timeout=300, output_format="text", keep=False, rebuild_image=False, runner=None, quiet=False):
    """Fetch, run and report; return the exit code (3 danger, 1 review, 0 clear, 2 error)."""
    runner = runner or subprocess.run
    project = Path(target)
    if not project.is_dir():
        print("aeppo: error: {} is not a directory (clone it first, for example with aeppo check)".format(target), file=sys.stderr)
        return 2
    project = Path(os.path.abspath(str(project)))
    if "," in str(project) or "\n" in str(project):
        print("aeppo: error: the project path cannot contain a comma or a newline (Docker's --mount syntax); move or rename it", file=sys.stderr)
        return 2
    tag = secrets.token_hex(4)
    fetch_name, run_name, volume = "aeppo-try-fetch-" + tag, "aeppo-try-run-" + tag, "aeppo-try-" + tag
    trace_volume = "aeppo-try-trace-" + tag
    planted = decoys()
    workdir = Path(tempfile.mkdtemp(prefix="aeppo-try-"))
    created = []

    def note(message):
        if not quiet:
            print(message, file=sys.stderr)

    try:
        chosen = plan(project, command)
        if _docker(["info"], runner, check=False).returncode != 0:
            raise TryError("Docker is not running; start Docker Desktop (or your Docker engine) and try again")
        ensure_image(runner, rebuild_image, quiet)
        _docker(["volume", "create", volume], runner)
        created.append(("volume", volume))
        _docker(["volume", "create", trace_volume], runner)
        created.append(("volume", trace_volume))
        note("aeppo: 1/2 fetching dependencies with install scripts off ({})".format(chosen.kind))
        created.append(("container", fetch_name))
        fetched = _docker(_fetch_args(fetch_name, volume, project, chosen.fetch), runner, check=False, timeout=1800)
        fetch_ok = fetched.returncode == 0
        if not fetch_ok:
            note("aeppo: warning: fetching failed; running anyway with what was fetched:\n" + _logs(runner, fetch_name, 15))
        note("aeppo: 2/2 running the install with the network off, under strace, with decoy credentials")
        created.append(("container", run_name))
        _docker(_run_args(run_name, volume, chosen.run, planted, timeout, trace_volume), runner, check=False, timeout=timeout + 120)
        output = _logs(runner, run_name)
        _docker(["cp", run_name + ":/trace", str(workdir)], runner)
        diff = _docker(["diff", run_name], runner, check=False)
        diff_lines = (diff.stdout or b"").decode("utf-8", "replace").splitlines()
        events = read_trace(workdir / "trace")
        found, summary = analyze(events, planted, diff_lines, _startup_files(workdir / "trace"))
        status = ((workdir / "trace" / "status").read_text().strip() if (workdir / "trace" / "status").is_file() else "") or "?"
    except TryError as error:
        print("aeppo: error: {}".format(error), file=sys.stderr)
        return 2
    finally:
        if not keep:
            for kind, name in reversed(created):
                _docker(["rm", "-f", name] if kind == "container" else ["volume", "rm", "-f", name], runner, check=False)
        shutil.rmtree(str(workdir), ignore_errors=True)

    level = verdict(found)
    exit_status = {"0": "finished", "124": "stopped after {} s".format(timeout), "137": "killed after {} s".format(timeout)}.get(status, "exited with status " + status)
    if output_format == "json":
        print(json.dumps({"verdict": level, "kind": chosen.kind, "fetched": fetch_ok, "install": exit_status, "programs": summary["programs"],
                          "hosts": summary["hosts"], "addresses": summary["addresses"], "trace_complete": not summary.get("truncated"),
                          "findings": [{"rule_id": item.rule_id, "severity": item.severity, "message": item.message, "recommendation": item.recommendation} for item in found]}, indent=2))
        return _EXIT[level]
    lines = ["aeppo try {}".format(project.name), "", _VERDICT[level], "",
             "Install ({}): {}{}".format(chosen.kind, exit_status, "" if fetch_ok else " (fetching dependencies failed)")]
    order = {"high": 0, "medium": 1, "low": 2}
    if found:
        lines += ["", "What it did:"]
        for item in sorted(found, key=lambda finding: (order.get(finding.severity, 1), finding.rule_id)):
            lines.append("  [{}|{}] {}".format(item.rule_id, item.severity, item.message))
    if summary.get("truncated"):
        lines += ["", "Warning: the trace was larger than {} MB and was read only in part; findings may be missing.".format(MAX_TRACE_BYTES // (1024 * 1024))]
    lines += ["", "Programs run: " + (", ".join("{} ({})".format(name, count) for name, count in sorted(summary["programs"].items(), key=lambda pair: (-pair[1], pair[0]))[:20]) or "none")]
    if summary["hosts"] or summary["addresses"]:
        lines.append("Network attempts (blocked): " + ", ".join(summary["hosts"] + summary["addresses"]))
    tail = [line for line in output.strip().splitlines() if line.strip()][-8:]
    if tail:
        lines += ["", "Last lines of its output:"] + ["  " + line[:200] for line in tail]
    lines += ["", "Nothing ran on this machine: the project ran in a container with no access to your files, the network off, and decoy credentials."]
    if keep:
        lines.append("Kept for inspection: container {}, volumes {} and {} (remove with docker rm {} {} && docker volume rm {} {}).".format(run_name, volume, trace_volume, fetch_name, run_name, volume, trace_volume))
    print("\n".join(lines))
    return _EXIT[level]
