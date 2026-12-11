"""aeppo watch: run the inventory on a schedule and report only what changed since the last run.

State is kept in a per-user directory (``last.json`` and ``history.jsonl``). The schedule is
installed only with ``aeppo watch install``: a LaunchAgent on macOS, a systemd user timer on
Linux, a Task Scheduler task on Windows; nothing needs administrator rights. Notifications pass
their text to ``osascript`` or ``notify-send`` as arguments, never through a shell or a script.
"""
import datetime
import json
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

from aeppo import inventory
from aeppo.findings import SEVERITY_ORDER

LABEL = "dev.aeppo.watch"
UNIT = "aeppo-watch"
TASK = "aeppo-watch"
_EXIT = {"danger": 3, "review": 1, "clear": 0}


def state_dir(home=None, env=None, platform=None):
    """Where watch keeps its state: AEPPO_STATE_DIR, else the platform's per-user state folder."""
    home = Path(home) if home else Path.home()
    env = os.environ if env is None else env
    platform = platform or sys.platform
    if env.get("AEPPO_STATE_DIR"):
        return Path(env["AEPPO_STATE_DIR"])
    if platform == "darwin":
        return home / "Library" / "Application Support" / "aeppo" / "watch"
    if platform.startswith("win") and env.get("LOCALAPPDATA"):
        return Path(env["LOCALAPPDATA"]) / "aeppo" / "watch"
    return Path(env.get("XDG_STATE_HOME") or home / ".local" / "state") / "aeppo" / "watch"


def _key(finding):
    return "\0".join((finding.rule_id, finding.path, finding.fingerprint or finding.message))


def snapshot(found):
    return {_key(item): {"rule_id": item.rule_id, "severity": item.severity, "where": item.path, "message": item.message, "recommendation": item.recommendation} for item in found}


def _write_atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(str(temporary), str(path))


def _load(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("findings"), dict) else None


def notify_macos(title, message, runner=None):
    """Show a macOS notification; the text goes to osascript as arguments, never as script source."""
    runner = runner or subprocess.run
    script = ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run"]
    try:
        runner(["/usr/bin/osascript"] + script + [title[:120], message[:240]], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass


def notify_linux(title, message, runner=None):
    """Show a desktop notification with notify-send, if it is installed; the text goes as arguments."""
    program = shutil.which("notify-send")
    if not program:
        return
    runner = runner or subprocess.run
    try:
        runner([program, "--app-name=aeppo", "--", title[:120], message[:240]], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass


def _default_notifier(platform):
    platform = platform or sys.platform
    if platform == "darwin":
        return notify_macos
    if platform.startswith("linux"):
        return notify_linux
    return lambda title, message: None


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def run(projects=(), offline=False, notify=False, state=None, home=None, env=None, system_paths=True, client=None, fetch_marketplace=None, notifier=None, platform=None):
    """Check once, compare with the last check, print what is new or fixed; return an exit code."""
    state = Path(state) if state else state_dir(home, env, platform)
    try:
        result = inventory.evaluate(offline, projects, home, env, system_paths, client, fetch_marketplace)
    except inventory.InventoryError as error:
        print("aeppo: error: {}".format(error), file=sys.stderr)
        return 2
    current = snapshot(result.found)
    previous = _load(state / "last.json")
    new_keys = [] if previous is None else sorted(set(current) - set(previous["findings"]), key=lambda key: (-SEVERITY_ORDER.get(current[key]["severity"], 1), key))
    fixed = 0 if previous is None else len(set(previous["findings"]) - set(current))
    # Programs set to start by themselves: a new one is reported even when it has no finding,
    # because that is how malware stays on a machine. State from older versions has no list yet.
    startup = {inventory.tool_label(source, tool, home): tool.extra.get("runs", "") for source, tools in result.inventory if source.kind == "startup" for tool in tools}
    previous_startup = previous.get("startup") if previous else None
    new_startup = sorted(set(startup) - set(previous_startup)) if isinstance(previous_startup, dict) else []
    when = _now()
    try:
        _write_atomic(state / "last.json", json.dumps({"time": when, "verdict": result.level, "findings": current, "startup": startup}, indent=1))
        with open(str(state / "history.jsonl"), "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"time": when, "verdict": result.level, "total": len(current), "new": len(new_keys), "fixed": fixed, "new_startup": len(new_startup), "first": previous is None}) + "\n")
    except OSError as error:
        print("aeppo: cannot write watch state in {}: {}".format(inventory.display(state, home), error.strerror or error), file=sys.stderr)
        return 2

    lines = ["aeppo watch ({})".format(when)]
    if previous is None:
        lines.append("First check: {} finding(s) recorded (verdict {}). Later checks report only what is new.".format(len(current), result.level.upper()))
        lines.append("See them with: aeppo inventory" + "".join(" --projects " + inventory.display(os.path.abspath(str(item)), home) for item in projects))
    elif not new_keys:
        lines.append("Nothing new since {} ({} finding(s), {} fixed).".format(previous.get("time", "the last check"), len(current), fixed))
    else:
        lines.append("{} new since {} ({} fixed):".format(len(new_keys), previous.get("time", "the last check"), fixed))
        for key in new_keys:
            item = current[key]
            lines.append("  [{}|{}] {}: {}".format(item["rule_id"], item["severity"], item["where"], item["message"]))
    if new_startup:
        lines.append("{} new startup item(s) since {}; check that you installed them:".format(len(new_startup), previous.get("time", "the last check")))
        lines += ["  {}{}".format(label, ": " + startup[label] if startup[label] else "") for label in new_startup]
    print("\n".join(lines))

    new_findings = [finding for finding in result.found if _key(finding) in set(new_keys)]
    level = inventory.verdict(new_findings) if new_keys else "clear"
    if notify and new_keys and level != "clear":
        first = current[new_keys[0]]
        message = "{} new finding(s). {}: {}".format(len(new_keys), first["where"], first["message"])
        (notifier or _default_notifier(platform))("aeppo: {}".format(level.upper()), message)
    elif notify and new_startup:
        message = "{} new startup item(s): {}".format(len(new_startup), new_startup[0])
        (notifier or _default_notifier(platform))("aeppo: new startup item", message)
    return _EXIT[level]


def _plist_path(home=None):
    return (Path(home) if home else Path.home()) / "Library" / "LaunchAgents" / (LABEL + ".plist")


def _systemd_dir(home=None, env=None):
    home = Path(home) if home else Path.home()
    env = os.environ if env is None else env
    return Path(env.get("XDG_CONFIG_HOME") or home / ".config") / "systemd" / "user"


def _systemd_quote(argument):
    """One ExecStart argument: quoted, with systemd's escapes for backslash, quote, % and $."""
    return '"' + argument.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def _windows_quote(argument):
    return '"' + argument.replace('"', '') + '"' if (" " in argument or not argument) else argument.replace('"', '')


def _check_schedule(projects, hour, minute):
    if not 0 <= hour <= 23 or not 0 <= minute <= 59:
        print("aeppo: error: --hour must be 0-23 and --minute 0-59", file=sys.stderr)
        return False
    for item in projects:
        if not Path(item).is_dir():
            print("aeppo: error: {} is not a directory".format(item), file=sys.stderr)
            return False
    return True


def _run(runner, command, **options):
    """Run a system command; None when the program does not exist."""
    try:
        return runner(command, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, **options)
    except (OSError, subprocess.SubprocessError):
        return None


def _ok(result):
    return result is not None and getattr(result, "returncode", 0) == 0


def _cron_hint(arguments, hour, minute):
    print("  {} {} * * * {}".format(minute, hour, " ".join(arguments)))


def install(projects=(), hour=9, minute=0, home=None, env=None, runner=None, platform=None, python=None):
    """Schedule ``aeppo watch run --notify`` every day: launchd on macOS, a systemd user timer on
    Linux, Task Scheduler on Windows. Other systems get a cron line to add by hand."""
    platform = platform or sys.platform
    python = python or sys.executable
    arguments = [python, "-I", "-m", "aeppo", "watch", "run", "--notify"] + [part for item in projects for part in ("--projects", os.path.abspath(str(item)))]
    if not _check_schedule(projects, hour, minute):
        return 2
    runner = runner or subprocess.run
    state = state_dir(home, env, platform)
    if platform == "darwin":
        return _install_launchd(arguments, hour, minute, home, state, runner)
    if platform.startswith("linux"):
        return _install_systemd(arguments, hour, minute, home, env, state, runner)
    if platform.startswith("win"):
        return _install_task(arguments, hour, minute, home, state, runner)
    print("aeppo watch install supports macOS, Linux (systemd) and Windows. On this system, schedule it yourself, for example with cron:")
    _cron_hint(arguments, hour, minute)
    return 0


def _installed(what, hour, minute, home, state, schedule):
    print("Installed: aeppo watch runs every day at {:02d}:{:02d} and {}.".format(hour, minute, what))
    print("  schedule: {}".format(schedule))
    print("  log and state: {}".format(inventory.display(state, home)))
    print("Run it now with: aeppo watch run   Remove it with: aeppo watch uninstall")
    return 0


def _install_launchd(arguments, hour, minute, home, state, runner):
    state.mkdir(parents=True, exist_ok=True)
    plist = _plist_path(home)
    plist.parent.mkdir(parents=True, exist_ok=True)
    _write_atomic(plist, plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": arguments,
        "StartCalendarInterval": {"Hour": hour, "Minute": minute},
        # Run from aeppo's own folder so nothing in another working directory is imported.
        "WorkingDirectory": str(state),
        "StandardOutPath": str(state / "watch.log"),
        "StandardErrorPath": str(state / "watch.log"),
        "ProcessType": "Background",
    }).decode("utf-8"))
    domain = "gui/{}".format(os.getuid())
    runner(["/bin/launchctl", "bootout", domain + "/" + LABEL], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    loaded = runner(["/bin/launchctl", "bootstrap", domain, str(plist)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if getattr(loaded, "returncode", 0) != 0:
        print("aeppo: error: launchctl could not load {}".format(inventory.display(plist, home)), file=sys.stderr)
        return 2
    return _installed("notifies you about new findings", hour, minute, home, state, inventory.display(plist, home))


def _install_systemd(arguments, hour, minute, home, env, state, runner):
    state.mkdir(parents=True, exist_ok=True)
    folder = _systemd_dir(home, env)
    folder.mkdir(parents=True, exist_ok=True)
    service, timer = folder / (UNIT + ".service"), folder / (UNIT + ".timer")
    log = _systemd_quote(str(state / "watch.log"))[1:-1]
    _write_atomic(service, "\n".join([
        "[Unit]", "Description=aeppo watch: daily check of what is installed and what starts by itself", "",
        "[Service]", "Type=oneshot",
        # Run from aeppo's own folder so nothing in another working directory is imported.
        "WorkingDirectory=" + _systemd_quote(str(state))[1:-1],
        "ExecStart=" + " ".join(_systemd_quote(argument) for argument in arguments),
        "StandardOutput=append:" + log, "StandardError=append:" + log, "",
    ]))
    _write_atomic(timer, "\n".join([
        "[Unit]", "Description=Run aeppo watch every day", "",
        # Persistent: a check missed while the machine was off runs at the next start.
        "[Timer]", "OnCalendar=*-*-* {:02d}:{:02d}:00".format(hour, minute), "Persistent=true", "",
        "[Install]", "WantedBy=timers.target", "",
    ]))
    reloaded = _run(runner, ["systemctl", "--user", "daemon-reload"])
    enabled = _run(runner, ["systemctl", "--user", "enable", "--now", UNIT + ".timer"]) if _ok(reloaded) else None
    if not _ok(enabled):
        for path in (service, timer):
            try:
                path.unlink()
            except OSError:
                pass
        print("aeppo: error: could not start a systemd user timer (is systemd running for your user?). Schedule it with cron instead:", file=sys.stderr)
        _cron_hint(arguments, hour, minute)
        return 2
    return _installed("notifies you about new findings (with notify-send, when installed)", hour, minute, home, state, inventory.display(timer, home))


def _install_task(arguments, hour, minute, home, state, runner):
    state.mkdir(parents=True, exist_ok=True)
    command = " ".join(_windows_quote(argument) for argument in arguments)
    if len(command) > 261:
        print("aeppo: error: the command is longer than Task Scheduler accepts (261 characters); use fewer or shorter --projects paths", file=sys.stderr)
        return 2
    created = _run(runner, ["schtasks", "/Create", "/F", "/SC", "DAILY", "/TN", TASK, "/ST", "{:02d}:{:02d}".format(hour, minute), "/TR", command])
    if not _ok(created):
        print("aeppo: error: Task Scheduler (schtasks) could not create the task", file=sys.stderr)
        return 2
    return _installed("records what is new", hour, minute, home, state, "Task Scheduler task " + TASK)


def uninstall(home=None, runner=None, platform=None, env=None):
    platform = platform or sys.platform
    runner = runner or subprocess.run
    removed = False
    if platform == "darwin":
        plist = _plist_path(home)
        if plist.exists():
            runner(["/bin/launchctl", "bootout", "gui/{}/{}".format(os.getuid(), LABEL)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            plist.unlink()
            removed = True
    elif platform.startswith("linux"):
        folder = _systemd_dir(home, env)
        files = [folder / (UNIT + ".service"), folder / (UNIT + ".timer")]
        if any(path.exists() for path in files):
            _run(runner, ["systemctl", "--user", "disable", "--now", UNIT + ".timer"])
            for path in files:
                if path.exists():
                    path.unlink()
            _run(runner, ["systemctl", "--user", "daemon-reload"])
            removed = True
    elif platform.startswith("win"):
        removed = _ok(_run(runner, ["schtasks", "/Delete", "/F", "/TN", TASK]))
    if not removed:
        print("aeppo watch is not installed.")
        return 0
    print("Removed the aeppo watch schedule. Its history is kept in {}.".format(inventory.display(state_dir(home, env, platform), home)))
    return 0


def _schedule(home, env, platform, runner):
    if platform == "darwin":
        plist = _plist_path(home)
        return inventory.display(plist, home) if plist.exists() else None
    if platform.startswith("linux"):
        timer = _systemd_dir(home, env) / (UNIT + ".timer")
        return inventory.display(timer, home) if timer.exists() else None
    if platform.startswith("win"):
        return "Task Scheduler task " + TASK if _ok(_run(runner or subprocess.run, ["schtasks", "/Query", "/TN", TASK])) else None
    return None


def status(home=None, env=None, platform=None, limit=10, runner=None):
    platform = platform or sys.platform
    state = state_dir(home, env, platform)
    where = _schedule(home, env, platform, runner)
    schedule = "installed ({})".format(where) if where else "not installed (aeppo watch install)"
    print("Schedule: " + schedule)
    try:
        entries = [json.loads(line) for line in (state / "history.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, ValueError):
        entries = []
    if not entries:
        print("No checks yet. Run: aeppo watch run")
        return 0
    print("Last {} check(s):".format(min(limit, len(entries))))
    for entry in entries[-limit:]:
        label = "first check" if entry.get("first") else "{} new, {} fixed".format(entry.get("new", 0), entry.get("fixed", 0))
        if entry.get("new_startup"):
            label += ", {} new startup item(s)".format(entry["new_startup"])
        print("  {}  {:<6}  {} finding(s), {}".format(entry.get("time", "?"), str(entry.get("verdict", "?")).upper(), entry.get("total", 0), label))
    return 0
