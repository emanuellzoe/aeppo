"""Programs running in the background that execute code passed on their command line.

Loaders such as the PolinRider campaign's start ``node -e "<decrypted payload>"`` detached from
any terminal, so the payload never touches the disk and the process lives until the next reboot.
A Node.js, Bun or Deno process that runs inline code with no terminal attached is reported.

On Linux the process table is read from ``/proc``; on macOS from ``/bin/ps`` (the system's own
program, run without a shell). Nothing else is run. The inline code is never shown or stored:
reports carry its length and which risky operations it mentions, because a command line can hold
tokens.
"""
import os
import re
import subprocess
import sys
from collections import namedtuple
from pathlib import Path

Process = namedtuple("Process", "pid ppid attached argv")

_RUNTIMES = {"node", "nodejs", "bun", "deno"}
_INLINE_FLAGS = {"-e", "--eval", "-p", "--print"}
_PS = "/bin/ps"
# What makes inline code more than a one-liner check: running programs, decoding, reaching the network.
_RISKY = (
    ("starts programs", re.compile(r"child_process|\bspawn\s*\(|\bexecSync\s*\(|\bexec\s*\(")),
    ("evaluates code", re.compile(r"\beval\s*\(|\bFunction\s*\(|\bvm\.run")),
    ("decodes data", re.compile(r"base64|Buffer\.from\s*\(|\batob\s*\(|fromCharCode")),
    ("uses the network", re.compile(r"https?://|\bfetch\s*\(|require\(\s*['\"]https?['\"]|\bnet\.connect|\bWebSocket\b|trongrid|bsc-dataseed")),
)
_LONG_CODE = 500


def supported(platform=None):
    platform = platform or sys.platform
    return platform.startswith("linux") or platform == "darwin"


def _linux_processes(proc):
    found = []
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            argv = [part.decode("utf-8", "replace") for part in (entry / "cmdline").read_bytes().split(b"\0") if part]
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # pid (comm) state ppid pgrp session tty_nr ...; comm may hold spaces and parentheses.
        fields = stat[stat.rfind(")") + 2:].split()
        if not argv or len(fields) < 5:
            continue
        found.append(Process(int(entry.name), int(fields[1]), fields[4] != "0", argv))
    return found


def _ps_processes(runner):
    result = runner([_PS, "-axww", "-o", "pid=,ppid=,tty=,command="], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    timeout=20, check=False, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    found = []
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[0].isdigit() and parts[1].isdigit():
            # ps joins argv with spaces; a split is close enough to find the program and its flags.
            found.append(Process(int(parts[0]), int(parts[1]), parts[2] not in {"??", "?", "-"}, parts[3].split()))
    return found


def running(platform=None, runner=None, proc=None):
    """Return the Processes on this machine, or [] where the table cannot be read."""
    platform = platform or sys.platform
    try:
        if platform.startswith("linux"):
            return _linux_processes(Path(proc) if proc else Path("/proc"))
        if platform == "darwin":
            return _ps_processes(runner or subprocess.run)
    except (OSError, subprocess.SubprocessError):
        pass
    return []


def inline_code(argv):
    """Return (runtime, flag, code) when ``argv`` runs a JavaScript runtime on inline code, else None."""
    if not argv:
        return None
    program = os.path.basename(argv[0].replace("\\", "/")).lower()
    if program.endswith(".exe"):
        program = program[:-4]
    if program not in _RUNTIMES:
        return None
    arguments = argv[1:]
    if program == "deno" and arguments[:1] == ["eval"]:
        return program, "eval", " ".join(arguments[1:])
    for index, argument in enumerate(arguments):
        flag, _, attached = argument.partition("=")
        if flag in _INLINE_FLAGS:
            code = attached if attached else " ".join(arguments[index + 1:])
            return program, flag, code
        if not argument.startswith("-"):
            return None  # a script file comes first: later -e belongs to the script
    return None


def findings(processes, own_pid=None):
    """Return [(Process, name, severity, message)] for detached runtimes running inline code."""
    own_pid = os.getpid() if own_pid is None else own_pid
    reported = []
    for process in processes:
        if process.attached or process.pid == own_pid:
            continue
        found = inline_code(process.argv)
        if not found:
            continue
        program, flag, code = found
        risky = [label for label, pattern in _RISKY if pattern.search(code)]
        severity = "high" if risky or len(code) >= _LONG_CODE else "medium"
        details = "{} characters of inline code".format(len(code)) + ("; it {}".format(", ".join(risky)) if risky else "")
        message = "{} {} is running code from its command line with no terminal attached (pid {}, parent {}; {}). Loaders start like this so the payload never touches the disk.".format(
            program, flag, process.pid, process.ppid, details)
        reported.append((process, "{} {} (pid {})".format(program, flag, process.pid), severity, message))
    return reported
