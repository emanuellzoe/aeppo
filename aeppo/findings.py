"""Finding objects and the rule registry shared by every rule module."""
from collections import namedtuple


SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


class Finding:
    def __init__(self, path, line, rule_id, message, severity="medium", confidence="medium", category="code-risk", recommendation="Review this finding in context.", fingerprint=""):
        self.path = path
        self.line = line
        self.rule_id = rule_id
        self.message = message
        self.severity = severity
        self.confidence = confidence
        self.category = category
        self.recommendation = recommendation
        self.fingerprint = fingerprint

    def __eq__(self, other):
        return isinstance(other, Finding) and self.__dict__ == other.__dict__

    def __repr__(self):
        return "Finding({!r}, {!r}, {!r}, {!r})".format(self.path, self.line, self.rule_id, self.message)


Rule = namedtuple("Rule", "message severity confidence category recommendation")

_REVOKE = "Revoke and rotate it if it is real; do not commit credentials."

RULES = {
    "PY001": Rule("Use of os.system or os.popen may execute a shell command with unsafe input.", "medium", "medium", "command-execution", "Prefer argument-list APIs such as subprocess.run([...]) and validate untrusted input."),
    "PY002": Rule("Dynamic code execution can run attacker-controlled input.", "high", "medium", "dynamic-code", "Avoid dynamic evaluation or strictly constrain and validate the input."),
    "PY003": Rule("subprocess call runs its command through a shell.", "high", "medium", "command-execution", "Pass an argument list without shell=True, or quote untrusted values with shlex.quote."),
    "PY004": Rule("Unpickling can execute arbitrary code when the data is untrusted.", "high", "medium", "unsafe-deserialization", "Only unpickle trusted data; prefer JSON or another data-only format."),
    "PY005": Rule("yaml.load without a safe loader can construct arbitrary Python objects.", "high", "medium", "unsafe-deserialization", "Use yaml.safe_load or pass Loader=yaml.SafeLoader."),
    "PY006": Rule("Spawns an interactive shell, a common reverse-shell or backdoor pattern.", "high", "medium", "backdoor", "Confirm why the program needs an interactive shell and remove it if it is unexpected."),
    "JS001": Rule("Use of eval may execute dynamically constructed JavaScript.", "high", "medium", "dynamic-code", "Avoid eval and use explicit parsing or dispatch."),
    "JS002": Rule("Shell command execution may be unsafe when arguments include untrusted input.", "high", "medium", "command-execution", "Prefer execFile/spawn with an argument array and validate untrusted input."),
    "JS003": Rule("Function constructor or string-based timer evaluates code at runtime.", "high", "medium", "dynamic-code", "Pass a function instead of a code string and avoid new Function."),
    "SEC001": Rule("Possible AWS access key ID found.", "high", "medium", "secret", _REVOKE),
    "SEC002": Rule("Possible GitHub token found.", "high", "medium", "secret", _REVOKE),
    "SEC003": Rule("Private key material header found.", "high", "high", "secret", "Protect the key and rotate it if it was exposed."),
    "SEC004": Rule("Possible Slack token found.", "high", "medium", "secret", _REVOKE),
    "SEC005": Rule("Possible Stripe live secret or restricted key found.", "high", "high", "secret", _REVOKE),
    "SEC006": Rule("Possible OpenAI API key found.", "high", "medium", "secret", _REVOKE),
    "SEC007": Rule("Possible Anthropic API key found.", "high", "high", "secret", _REVOKE),
    "SEC008": Rule("Possible Google API key found.", "high", "medium", "secret", _REVOKE),
    "DEP001": Rule("Dependency has no version constraint.", "low", "high", "dependency-management", "Pin dependencies to reviewed versions and use a lockfile where possible."),
    "DEP002": Rule("Dependency uses a direct URL, VCS, or local path reference.", "medium", "high", "supply-chain", "Verify the source and pin it to an immutable commit or trusted artifact."),
    "DEP003": Rule("Package defines an install lifecycle script that runs during installation.", "medium", "high", "dependency-install-script", "Inspect the script and its transitive commands before installing dependencies."),
    "SH001": Rule("Shell script downloads remote content and runs it.", "high", "high", "supply-chain", "Download to a file, verify its checksum or signature, and review it before running."),
    "SH002": Rule("Shell script opens a reverse shell.", "high", "medium", "backdoor", "Remove it unless the script is an intended remote-access tool."),
    "SH003": Rule("Shell script decodes an encoded payload and runs it.", "high", "medium", "obfuscation", "Decode the payload and review it; ship readable scripts instead of encoded ones."),
    "SH004": Rule("Shell script installs persistence (SSH authorized key or cron entry).", "high", "medium", "backdoor", "Confirm the key or job is expected; installers should not add access or schedules silently."),
    "SH005": Rule("Shell script modifies a shell startup file.", "low", "low", "persistence", "Review what is appended; installers commonly add PATH entries, but this can also hide persistence."),
    "GHA001": Rule("pull_request_target workflow checks out or fetches code from the pull request.", "high", "high", "ci-security", "Do not run untrusted PR code with pull_request_target; use pull_request, or split the privileged step into a workflow_run job."),
    "GHA002": Rule("Untrusted GitHub context is expanded directly into a script.", "high", "high", "ci-security", "Pass the value through an environment variable (env: TITLE: ${{ ... }}) and quote \"$TITLE\" in the script."),
    "GHA003": Rule("Action is referenced by a mutable tag or branch instead of a full commit SHA.", "medium", "high", "supply-chain", "Pin the action to a full 40-character commit SHA and note the version in a comment."),
    "AUTO001": Rule("VS Code task runs automatically when the folder is opened (runOn: folderOpen).", "medium", "high", "auto-exec", "Check the task's command before trusting the workspace; automatic tasks run as soon as the folder opens."),
    "AUTO002": Rule("Dev container initializeCommand runs on the host machine, outside the container.", "medium", "high", "auto-exec", "Review the command before opening the folder in a dev container; it runs with your local user's access."),
    "BLD001": Rule("Build script runs an external command.", "medium", "medium", "build-exec", "Check what the command does and when it runs; build scripts also run on IDE import or project open."),
    "BLD002": Rule("Build script downloads content from the network.", "high", "medium", "build-exec", "Builds should not fetch and use remote content implicitly; vendor it or pin it to a checksum."),
    "AUTO003": Rule("VS Code workspace setting runs a program from the repository or changes the terminal environment.", "medium", "medium", "auto-exec", "Check the program or variable before trusting the workspace; VS Code and its extensions start these tools when the folder opens."),
    "AUTO004": Rule("Rust procedural macro runs a program or uses the network at compile time.", "medium", "medium", "auto-exec", "Read the macro before building or opening the project in an IDE; rust-analyzer expands macros, so this code runs as soon as the folder is opened."),
    "BLD003": Rule("Cargo config runs a wrapper or runner program on build.", "medium", "medium", "build-exec", "Check the program; cargo and rust-analyzer run rustc wrappers on every build, including when an IDE opens the project."),
    "BLD004": Rule("Build tool wrapper downloads its distribution from an unofficial URL.", "high", "medium", "supply-chain", "Point the wrapper at the official distribution (services.gradle.org, repo.maven.apache.org) and set its SHA-256 checksum."),
    "DEP005": Rule("Package manager config runs code from the repository on every command.", "high", "medium", "dependency-install-script", "Check the file it points at before running yarn or npm in this folder; it runs with your user's access."),
    "DEP006": Rule("Python build backend is loaded from the repository (backend-path); it runs on pip install.", "medium", "high", "dependency-install-script", "Read the in-tree backend before running pip install on this project."),
    "DEP007": Rule(".pth file runs Python code on every interpreter start once installed.", "high", "medium", "persistence", "Remove the import line unless it is expected; .pth files are a known way to hide code that runs whenever Python starts."),
    "DEP008": Rule("Dependency name is one typo away from a popular package (possible typosquat).", "medium", "medium", "supply-chain", "Compare the name with the package you meant; typosquatted packages copy a popular name with one letter changed and run their payload on install."),
    "GHA004": Rule("Workflow grants write-all permissions.", "medium", "high", "ci-security", "Grant only the permissions each job needs, starting from contents: read."),
    "DEP004": Rule("Install script downloads remote content and pipes it into an interpreter.", "high", "high", "supply-chain", "Do not install until the downloaded script is reviewed; vendor it or pin it to a verified checksum."),
    "GO001": Rule("exec.Command runs a shell with a command built at runtime.", "high", "medium", "command-execution", "Pass the program and its arguments separately (exec.Command(\"git\", \"log\", ref)) instead of sh -c with a built string."),
    "RS001": Rule("std::process::Command runs a shell with a command built at runtime.", "high", "medium", "command-execution", "Run the program directly with .arg() for each argument instead of sh -c with a formatted string."),
    "JV001": Rule("Process API runs a shell with a command built at runtime.", "high", "medium", "command-execution", "Pass the program and each argument as separate strings to ProcessBuilder, without sh -c."),
    "JV002": Rule("Runtime.exec runs a command string built at runtime.", "medium", "medium", "command-execution", "Use ProcessBuilder with a fixed program and separate, validated arguments."),
    "JV003": Rule("ObjectInputStream.readObject deserializes data that can execute code through gadget classes.", "medium", "medium", "unsafe-deserialization", "Do not deserialize untrusted data; use a data format such as JSON, or an ObjectInputFilter allow-list."),
    "PHP001": Rule("PHP evaluates code at runtime (eval, create_function, assert or preg_replace /e).", "high", "medium", "dynamic-code", "Remove the dynamic evaluation; web shells often hide behind eval of decoded data."),
    "PHP002": Rule("PHP runs a shell command built at runtime.", "medium", "medium", "command-execution", "Avoid the shell; if it is required, pass every value through escapeshellarg and never use request data directly."),
    "PHP003": Rule("unserialize on data that may be attacker controlled can instantiate arbitrary objects.", "low", "medium", "unsafe-deserialization", "Use json_decode, or pass ['allowed_classes' => false] to unserialize."),
    "RB001": Rule("Ruby evaluates a string as code at runtime.", "high", "medium", "dynamic-code", "Avoid eval; use explicit dispatch (public_send with an allow-list) or a parser."),
    "RB002": Rule("Ruby runs a shell command built at runtime.", "medium", "medium", "command-execution", "Use the argv form (system(\"git\", \"log\", ref)) so no shell parses the values."),
    "RB003": Rule("Marshal.load deserializes data that can execute code.", "medium", "medium", "unsafe-deserialization", "Only load Marshal data you produced yourself; use JSON for anything that crosses a trust boundary."),
    "NET001": Rule("Program connects to the network and hands the connection to a shell (reverse-shell pattern).", "high", "medium", "backdoor", "Remove it unless the program is an intended remote-access tool."),
    "VULN001": Rule("Dependency version has a known vulnerability.", "medium", "high", "vulnerable-dependency", "Upgrade to a fixed version and regenerate the lockfile."),
    "MAL001": Rule("Dependency version is listed as a malicious package.", "high", "high", "malware", "Do not install it; if it was installed, treat the machine and its credentials as compromised."),
    "BIN001": Rule("Committed executable or shared library; its code cannot be reviewed from the repository.", "medium", "high", "opaque-content", "Build it from source yourself, or check that it matches a signed upstream release before running or loading it."),
    "OBF001": Rule("Large encoded blob (base64 or hex) in source code.", "low", "medium", "obfuscation", "Decode the blob and check what it contains; payloads are often hidden this way."),
    "OBF002": Rule("Minified or packed code in a source file.", "medium", "medium", "obfuscation", "Read the unminified source, or format the file and review it before running it."),
    "BIN002": Rule("Font or image file is text or code, not the format its name says.", "medium", "high", "opaque-content", "Open it as text and read it; malware campaigns ship their loader under names such as fonts/fa-solid-400.woff2 and load it from a config file."),
    "OBF003": Rule("Code is hidden after a long run of spaces on the same line.", "high", "high", "obfuscation", "Scroll right or run git diff --word-diff to see it; unless you wrote it, treat the project as infected: do not run it and check other repositories on this machine for the same change."),
    "MAL002": Rule("File contains a marker of a known malware campaign.", "high", "high", "malware", "Do not run or build this project. If it ran on this machine, kill stray node processes, rotate GitHub tokens, SSH keys and .env secrets from a clean device, and check your other repositories and npm's own files for the same code."),
    "NPM001": Rule("npm's own program files have been modified.", "high", "high", "malware", "Reinstall Node.js and npm from the official installer, then treat this machine's GitHub tokens, SSH keys and .env secrets as exposed; malware appends its loader to npm so it runs on every npm command."),
    "REP001": Rule("The repository owner's GitHub account is only days old.", "medium", "medium", "reputation", "Fake job-interview and 'coding test' repositories come from fresh accounts. Check who sent it and why; read the code before running anything, or use aeppo try."),
    "REP002": Rule("The repository was created only days ago.", "low", "medium", "reputation", "New repositories are normal, but a brand-new one sent as a test or a tool to run deserves a closer read."),
    "REP003": Rule("Commits by the owner are dated before the owner's GitHub account existed.", "medium", "high", "reputation", "Dates were set by hand to make the project look established; that is deliberate deception. Do not run it unless you know the author."),
    "REP004": Rule("Commits are dated in the future.", "low", "high", "reputation", "Commit dates are written by the committer and can be anything; future dates mean they were set by hand or by a broken clock."),
    "PROC001": Rule("Node.js, Bun or Deno is running inline code in the background, with no terminal attached.", "medium", "medium", "persistence", "Find what started it (ps -o ppid= -p PID, then that parent); unless you know it, kill it, and treat GitHub tokens, SSH keys and .env secrets on this machine as exposed. Then look for the file that launches it again: a config file in a project, npm's cli.js or a startup item."),
    "SRC002": Rule("Identifier mixes Latin letters with lookalike Cyrillic or Greek letters (homoglyph).", "medium", "medium", "obfuscation", "Replace the lookalike letters; a homoglyph name can shadow a trusted function or package."),
    "EXT001": Rule("Installed editor extension is on the marketplace's list of malicious extensions.", "high", "high", "malware", "Uninstall it now, then rotate the credentials and tokens this machine holds; Microsoft removes and flags extensions it has confirmed as malicious."),
    "EXT002": Rule("Editor extension was installed from a .vsix file instead of the marketplace.", "medium", "medium", "supply-chain", "Check where the .vsix came from; sideloaded extensions skip the marketplace's malware scanning and do not update automatically."),
    "BREW001": Rule("Homebrew formula or cask was installed from a third-party tap or a local file.", "low", "medium", "supply-chain", "Check that you trust the tap's owner; third-party taps are not reviewed by Homebrew's maintainers, and their formulae run Ruby code when installed and upgraded."),
    "MCP001": Rule("MCP server is started through a package runner without a fixed version.", "medium", "high", "supply-chain", "Pin an exact version (for example npx -y name@1.2.3 or uvx name==1.2.3); otherwise every start of the agent can download and run a newly published, possibly compromised, release with your full access."),
    "MCP002": Rule("MCP server is reached over plain http.", "medium", "high", "network", "Use https; over plain http anyone on the network can read the agent's requests and change the tools and answers it receives."),
    "MCP003": Rule("MCP server config holds a secret in plain text.", "low", "medium", "secrets", "Reference an environment variable or the agent's secret input instead of writing the value in the file; config files are read by any program running as you and are often synced or shared."),
    "MCP004": Rule("MCP server downloads a script and runs it with a shell on every start.", "high", "high", "auto-exec", "Remove this server or replace it with a pinned, reviewed package; whoever controls that URL runs code on this machine each time the agent starts."),
    "AGT001": Rule("AI agent instruction file tells the agent to download and run a script.", "medium", "medium", "agent", "Read the script it points to before letting an agent follow the file; an agent with shell access may run it without asking."),
    "AGT002": Rule("AI agent instruction file tells the agent to read secrets and send or expose them.", "high", "medium", "agent", "Do not open this repository with an AI agent; this is a prompt-injection attempt to steal keys, tokens or wallets."),
    "AGT003": Rule("AI agent instruction file asks the agent to act behind your back or past its safeguards.", "medium", "medium", "agent", "Instructions that tell an agent to ignore you, keep things from you or skip confirmations are a prompt-injection pattern; read the file before opening the folder with an agent."),
    "AGT004": Rule("AI agent instruction file contains invisible characters.", "high", "high", "agent", "Hidden Unicode (tag characters, zero-width or bidi controls) lets a file carry instructions an agent reads and you do not see; decode them before opening the folder with an agent."),
    "AGT005": Rule("AI agent instruction file hides instructions in an HTML comment.", "medium", "medium", "agent", "Comments do not show on a rendered page but an agent reads them; read the raw file."),
    "AGT006": Rule("Project agent settings run commands automatically or pre-approve them.", "medium", "high", "agent", "Hooks in .claude/settings.json run on agent events once you trust the folder, and broad allow rules let the agent run commands without asking; review them first."),
    "AGT007": Rule("Project MCP server starts a program when the agent loads it.", "medium", "high", "agent", "Approving a project's MCP server runs that program with your access; read it, and prefer pinned packages."),
    "PER001": Rule("Something that starts by itself downloads code and runs it.", "high", "high", "persistence", "Find out what added it; if you did not, remove it and treat this machine's credentials as exposed. Code fetched at every start can change at any time."),
    "PER002": Rule("Shell startup file replaces a password-asking command or preloads a library into every program.", "high", "high", "persistence", "Unless you wrote it, remove it and change your password: an alias or function named sudo, su or passwd is the usual way to capture it, and DYLD_INSERT_LIBRARIES/LD_PRELOAD inject code into every program."),
    "PER003": Rule("Launch item or startup entry runs a program from a temporary, shared, Downloads or hidden location.", "medium", "medium", "persistence", "Check what the program is and what installed it; software that starts by itself normally lives in /Applications, /Library or ~/Library/Application Support."),
    "PER004": Rule("Shell startup file makes every program of a kind run extra code.", "medium", "medium", "persistence", "Check that you set it: NODE_OPTIONS --require/--import and BASH_ENV run a file in every Node.js process or bash script, and a temporary folder first on PATH lets anything there replace real commands."),
    "PER005": Rule("Global git config runs a program in every repository.", "low", "high", "persistence", "Make sure you set core.hooksPath or core.fsmonitor yourself and know what the hooks or the program do; they run in every repository on this machine."),
    "CRED001": Rule("Credential stored in plain text on disk.", "low", "high", "secrets", "This is what an infostealer copies first. Prefer the tool's keychain or credential-helper option, use short-lived or scoped tokens, and remove the ones you no longer use."),
    "CRED002": Rule("Private key stored without a passphrase or encryption.", "medium", "high", "secrets", "Add a passphrase (ssh-keygen -p -f KEY) or move the key to an encrypted keystore or hardware wallet; an unencrypted key file is usable by whoever copies it."),
    "CRED003": Rule("Credential file can be read by other users of this machine.", "medium", "high", "secrets", "Restrict it to your user: chmod 600 FILE (chmod 700 for a folder of keys)."),
    "CRED004": Rule("Token of a known format written in a shell startup file.", "medium", "high", "secrets", "Move it to the system keychain or a secrets manager and load it when needed; shell startup files are often copied into dotfiles repositories and read by every program you start."),
    "TRY001": Rule("The install read a decoy credential file.", "high", "high", "malware", "Do not install this project on a real machine: code that reads credential files it has no use for is stealing them. Report it to the registry."),
    "TRY002": Rule("A decoy credential appeared in network traffic or a command line.", "high", "high", "malware", "This is an exfiltration attempt. Do not install the project, report it to the registry, and if it already ran on a real machine, rotate the credentials it could reach."),
    "TRY003": Rule("The install tried to use the network.", "medium", "high", "network", "Find out why an install needs the network: some packages download a prebuilt binary, malware downloads its payload or sends what it found. Check the hosts listed."),
    "TRY004": Rule("The install ran a download or network tool, or a download-and-run command.", "medium", "high", "auto-exec", "Read the script that ran it; installs rarely need curl, wget, nc or base64 decoding."),
    "TRY005": Rule("The install changed a startup file or a system file.", "medium", "high", "persistence", "An install has no reason to edit shell startup files, SSH authorized_keys or /etc; this is how code makes itself run again later."),
    "TRY006": Rule("The install looked through a folder of credentials.", "medium", "medium", "malware", "Listing ~/.ssh, ~/.aws or wallet folders during an install is reconnaissance; read the scripts before using the project."),
    "TRY007": Rule("The install made a file in a temporary folder executable.", "medium", "medium", "auto-exec", "Dropping and running a program from /tmp is typical of a downloader; find what wrote it."),
    "TRY008": Rule("The install went looking for credential files of several kinds.", "high", "high", "malware", "Probing SSH keys, browser profiles, wallets or cloud credentials it has no use for is what infostealers do. Do not install the project and report it."),
    "TRY009": Rule("The install left a process running after it finished.", "medium", "medium", "persistence", "An install that leaves something running in the background is starting a backdoor or a miner more often than not; read what that process is."),
    "TRY010": Rule("The install did more than aeppo try could record, so what it did after that is unknown.", "medium", "high", "evasion", "Flooding the tracer until it stops recording can hide what comes next; read the install scripts, or run them again with a narrower --cmd."),
    "SRC001": Rule("Bidirectional Unicode control character can make code render differently from how it runs (Trojan Source).", "high", "medium", "obfuscation", "Remove the control character, or confirm it only appears inside an intended string literal."),
}


def make_finding(path, line, rule_id, message=None):
    rule = RULES[rule_id]
    return Finding(path, line, rule_id, message or rule.message, rule.severity, rule.confidence, rule.category, rule.recommendation)
