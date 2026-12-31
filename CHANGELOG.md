# Changelog

All notable changes to aeppo. Versions follow [Semantic Versioning](https://semver.org/); while the version is below 1.0, a minor release can add rules that report new findings on code that was clean before.

## Unreleased

- `DEP008`: a dependency in `package.json` (all dependency sections, and the real name behind an `npm:` alias), a `requirements*.txt` file or `pyproject.toml` (`[project]` dependencies, optional dependencies, `[build-system] requires`, dependency groups, Poetry) is reported when it is one typing slip away from a popular npm or PyPI package and is not popular itself, for example `expresss`, `crossenv`, `reqeusts` or `djnago`. The check is offline: ranked lists of 23,000 npm names (npm-high-impact) and 15,000 PyPI names (hugovk/top-pypi-packages) ship with aeppo, refreshed with `scripts/update_popular.py`. Files named like `requirements-dev.txt` are now scanned too. Known false positive in the benchmark: `eclint` (an EditorConfig linter) next to `eslint` in nvm.
- CI: the real `watch`/`inventory` job also runs on an Intel macOS runner (`macos-15-intel`) next to Apple silicon, because GitHub sometimes cancels arm64 macOS jobs for lack of runners; the test and watch jobs stop after 15 minutes of running instead of GitHub's 6-hour default.

## 0.31.0 (2026-12-30)

- `aeppo check --reputation` asks the GitHub API about the repository and its owner, sending only their names and no token: `REP001` the owner's account is under 30 days old, `REP002` the repository is under 14 days old, `REP003` commits by the owner are dated before the owner's account existed (hand-set dates, typical of fake "coding test" repositories), `REP004` commits dated in the future. They are at most medium, so they make a check say `REVIEW`, never `DANGER`. The text, JSON and HTML reports get a section with the owner's and repository's creation dates and stars; if the API cannot answer, the section says `NOT CHECKED`.
- `aeppo scan --branches` also checks every other local branch, remote-tracking branch and tag of a git repository for infected files (`MAL002`, `OBF003`, `BIN002`), since worms such as PolinRider commit or force-push their loader to every branch they can reach while keeping the original author and date. Files are read from git's object database (`git diff-tree` against the checked-out commit and `git cat-file --batch`), so nothing is checked out and no hook, filter or fsmonitor runs; only JavaScript/TypeScript sources and configs, components, `.vscode/tasks.json` and font or image files that differ from the checked-out commit are read. Each infected version is reported once with a count of the other branches carrying it. Partial clones are never fetched from: missing file contents are skipped and counted (git 2.44+; older git skips partial clones).
- `aeppo inventory` and `aeppo watch` read the running processes on macOS and Linux and report `PROC001` for a Node.js, Bun or Deno process that runs inline code (`node -e`, `--eval`, `-p`, `deno eval`) with no terminal attached: the PolinRider loader keeps itself alive this way without writing its payload to disk. It is high, and makes the verdict `DANGER`, when the code starts programs, evaluates or decodes data, uses the network or is 500+ characters long; otherwise medium. Linux is read from `/proc` without running anything, macOS from `/bin/ps` without a shell. The inline code is never shown or stored, only its length and what it does. Windows is not covered yet.

## 0.30.0 (2026-12-30)

- Detection for the PolinRider / "Contagious Interview" campaign that infects JavaScript projects through fake coding tests and npm packages ([community discussion](https://github.com/orgs/community/discussions/188732)):
  - `OBF003` (high): code placed after 150+ spaces or tabs on one line, out of view in editors and diffs, in any code or config file. The campaign appends its loader to `next.config.js`, `postcss.config.js`, `tailwind.config.js` and similar files this way.
  - `BIN002`: a font or image file that is text; `high` when it is code. The campaign ships a loader as `public/fonts/fa-solid-400.woff2`. Git LFS pointers are not reported.
  - `MAL002` (high): a known campaign marker (`global['!']='4-1928'` and its siblings, the string table name, the `global['r']=require` prelude) in a code or config file.
  - `aeppo inventory` reports `NPM001` (high) when npm's own `lib/cli.js`, `bin/npm-cli.js` or `bin/npx-cli.js` is oversized, packed, padded or marked; the campaign appends its loader there to run on every npm command. The files are read as text, never run.
  - `MAL002` and `OBF003` make `aeppo check` say `DANGER`, and `NPM001` makes `aeppo inventory` say `DANGER`.
- CI: the Tests and Action smoke workflows run on pushes to `main` and on pull requests, not on every branch push too, so each pull request commit is tested once. Duplicate macOS jobs waiting for a runner were being cancelled and blocking merges.

## 0.29.0 (2026-12-29)

- `aeppo dashboard` adds a "Where the findings are" table when findings are in more than one place: high, medium and low counts and the rules found, per repository or top-level folder for a scan (one row per project when a folder of projects was scanned), and per tool, project or credential for an inventory or watch report. Selecting a row, or the new Repository/Place filter, lists only that place's findings.
- Fixed: pipx package metadata with Windows CRLF line endings could read `Name:` or `Version:` lines from the long description as header fields, leaving the tool's version unknown or changing the dependency name/version sent to OSV. Only the metadata header is now parsed, for both LF and CRLF files.
- CI: inventory path assertions distinguish native paths from explicit POSIX/Windows examples; the mocked Task Scheduler test is no longer skipped on Windows by a POSIX-only class guard. The watch smoke job accepts only documented result codes 0/1/3 and fails on all other statuses, with regression coverage.
- CI: a new job runs `aeppo inventory`, `aeppo watch run` (twice), `watch status` and `dashboard --watch` for real on Ubuntu, macOS and Windows, offline and into a temporary state folder, so platform-specific paths are tested on each system and not only with a faked platform. It never installs the schedule.
- `aeppo inventory --format sarif` writes SARIF 2.1.0 for SARIF viewers and other tools. Each result points at the file or folder it is about (a credential file, an extension or global package folder), has a fingerprint that is stable between runs, and names the tool for package advisories. Paths under the home folder are relative to a `HOME` base that is described but not given, so the report does not carry the user name; paths elsewhere (such as `/opt/homebrew`) are absolute `file://` URIs.

## 0.28.0 (2026-12-13)

- Accuracy benchmark: `scripts/accuracy.py` scans 18 popular benign repositories pinned to a commit (cloned like `aeppo check`, read as text) and the detection corpus, and reports DANGER/REVIEW verdicts, findings per 1,000 files and detection per rule. `--check` compares with `benchmarks/baseline.json`; the new "Accuracy" workflow runs it on rule changes and weekly. Results are in the README.
- The corpus now covers every static rule: AI agent files (AGT001 to AGT007, MCP001 to MCP004), Slack, OpenAI and Google keys, and committed binaries. Agent samples are generated at test time so no injection text is committed.
- Fixed: `curl ... | sh` inside a Makefile `$(warning ...)`, `$(info ...)` or `$(error ...)` message, which make only prints, gave a DANGER verdict (spf13/cobra). A `$(shell ...)` inside the message is still checked, and `@echo` recipe lines are treated like `echo`.
- Fixed: SRC002 reported lookalike letters in whole-line comments, such as a comment explaining IDN homographs (stamparm/maltrail). Identifiers and strings are still checked.

## 0.27.0 (2026-12-11)

- `aeppo watch install`, `uninstall` and `status` work on Linux, with a systemd user timer (`Persistent=true`, so a check missed while the machine was off runs at the next start; arguments quoted for systemd, including `%` and `$`; falls back to printing a cron line when systemd is not running for the user), and on Windows, with a Task Scheduler task. No administrator rights are needed. On Linux, `--notify` uses `notify-send` when it is installed, passing the text as arguments.

## 0.26.1 (2026-12-10)

Security fixes, found by testing aeppo against itself:

- `aeppo scan` and `aeppo check` of a local folder no longer read a file through a symbolic link that points outside the folder (for example to `~/.aws/credentials` in a downloaded archive); such links are listed as warnings. The same holds for lockfiles and for files a `CLAUDE.md` imports with `@path`. (`aeppo check` of a URL was not affected: its clone does not create symbolic links.)
- `aeppo inventory` and `aeppo watch` no longer hang when a FIFO or another special file sits where a configuration or credential file is expected: files are opened without blocking and read only when they are regular files. Malware could otherwise have silenced the daily `watch` with one FIFO.
- `aeppo try` keeps its trace on a 300 MB tmpfs and copies it to a volume only root can open, so a project that floods system calls cannot fill the disk. A run whose trace filled up is reported with the new rule `TRY010` (REVIEW) instead of "nothing suspicious", since flooding the tracer can hide what comes next; processes are not reported as left running (`TRY009`) from a cut-off trace.

## 0.26.0 (2026-12-10)

- Added `aeppo dashboard REPORT.json --output dashboard.html`: an offline, read-only HTML viewer for saved `scan`, `check` and `inventory` JSON reports, and `aeppo dashboard --watch` for aeppo watch's latest check, history and startup items. It shows severity totals, search, severity/rule filters and finding details; a `check` report adds its verdict and a section filter and keeps `aeppo check`'s order (what runs on its own first, tests last); an `inventory` report adds its verdict and the sources that were checked. No server, external assets, or project code execution; report strings are treated as untrusted text, tables are HTML-escaped, and the page uses a restrictive Content Security Policy.
- Documentation: the README describes aeppo as it is now (check, scan, inventory, watch, try) and marks it as beta with advice to pin versions; `SECURITY.md` covers `aeppo try` and the `git ls-files` call; issue templates for false alarms, missed detections and bugs.

## 0.25.1 (2026-12-10)

- Fewer false alarms, found by checking 13 real repositories: `PY005` (and the other Python module rules) no longer treat a local object as the module it is named after (`yaml = YAML(typ="safe")` from ruamel, then `yaml.load`); `SRC002` ignores escape sequences next to a word (`"\nОставьте"`) and words that contain letters with no Latin lookalike (a real Russian or Greek word), while names that read as Latin are still reported; `AGT003` follows a "don't" on the line before a wrapped sentence, does not report "never tell the user to ...", and skips Markdown headings.

## 0.25.0 (2026-12-10)

- `aeppo scan` and `aeppo check` of a local folder skip build output: folders tagged with a standard `CACHEDIR.TAG` (Cargo's `target/`), and, in a git repository, untracked files that git ignores. Committed files are always scanned. git is run with `core.fsmonitor` and hooks turned off from the command line, so repository settings cannot make it run a program. `--include-ignored` scans everything. A Rust project with a built `target/` went from 232 findings about its own build artifacts to none.

## 0.24.1 (2026-12-09)

- Fixed false alarms in the AI agent checks: `AGT005` no longer reports marker comments such as `<!-- BEGIN:nextjs-agent-rules -->`, which Next.js 16 writes into `AGENTS.md` (a hidden instruction must be a sentence of at least four words), and `AGT002` no longer counts a secret word that is only part of a link (`https://app.example/wallet`).

## 0.24.0 (2026-12-09)

- `aeppo check` reads the files an AI agent follows when you open a repository with it (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, Cursor/Windsurf/Cline/Kiro rules, Copilot instructions and prompts, `.claude/commands` and `agents`), `.claude/settings.json` hooks and permissions, Claude Code plugin and Cursor hook files, the files `CLAUDE.md` imports with `@path`, `allowed-tools` in skill and command frontmatter, VS Code chat auto-approve settings, and project MCP configs, and reports them in a new section, "Opening it with an AI agent": instructions to download and run a script (`AGT001`), to read and send secrets (`AGT002`, DANGER), to act behind the user's back or skip confirmations (`AGT003`), invisible characters (`AGT004`, DANGER), instructions hidden in HTML comments (`AGT005`), hooks and broad pre-approvals (`AGT006`) and project MCP servers that start a program (`AGT007`), plus `MCP001`-`MCP004`. Wording rules skip code, tables, quoted examples and descriptions of attacks, so security guides and bug bounty skills are not reported.

## 0.23.0 (2026-12-09)

- New command `aeppo try DIR`: runs a project's install (npm or Python, or `--cmd`) in a throwaway Docker container with the network off, as an unprivileged user under `strace`, with decoy credentials in the home folder and environment, and reports what it did: decoys read (`TRY001`) or sent (`TRY002`), network attempts with the DNS names and the package whose install script made them (`TRY003`), download tools (`TRY004`), startup and system files changed, with the lines added (`TRY005`), credential folders listed (`TRY006`) and files it wrote in `/tmp` made executable (`TRY007`). It also reports looking for credential locations of several kinds, existing or not (`TRY008`, DANGER) and processes left running after the install (`TRY009`). `--cmd` runs after the install of an npm or Python project. Dependencies of a project with `package-lock.json` are fetched with `npm ci`. The sandbox uses an ordinary user and host name, removes `/.dockerenv`, limits `/tmp`, and includes curl, wget and git. Python dependencies without a wheel are fetched as source releases (checksum verified) and built only in the traced step; dependencies are followed through package metadata. `TRY004` ignores version and help checks and certificate work, and `TRY007` needs the file to be run. Dependencies are fetched first in a separate container with install scripts off; the host folder is mounted read-only only there. Needs Docker.

- `aeppo check`: a high finding in a Dockerfile (its `RUN` steps run in the image build, not on your machine) makes the verdict `REVIEW`, not `DANGER`. `SH001` ignores text printed by a script's own message helpers (`die "..."`, `warn`, `info`, `log_*`) as it does for `echo`. `PY003` no longer reports `shell=True` with a fixed string command that no shell rule flags (`"free -b"`).

## 0.22.0 (2026-12-08)

- `aeppo inventory` shows what an infostealer would take from this machine: SSH private keys (and whether they have a passphrase), NEAR and Solana key files, the plain-text token files of npm, PyPI, AWS, git, netrc, GitHub CLI, cargo, RubyGems, Kubernetes, Docker, Vercel, Google Cloud and Terraform, tokens in shell startup files, and, with `--projects`, `.env` files. Only places, kinds and counts are reported; no value is ever shown or sent. New rules: `CRED001` (plain-text credential, low), `CRED002` (private key without passphrase or encryption), `CRED003` (credential file readable by other users) and `CRED004` (known token format in a shell startup file).

## 0.21.0 (2026-12-08)

- `aeppo inventory` lists what is set to start by itself and checks it for persistence patterns: launch agents and daemons (`~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`), systemd user units and autostart entries, shell startup files (`~/.zshrc`, `~/.bashrc`, `~/.profile` and the like) and the global git config with its `core.hooksPath` hooks. Everything is read as text; nothing is loaded, sourced or run. New rules: `PER001` (downloads code and runs it), `PER002` (alias or function replacing `sudo`/`su`/`passwd`, or `DYLD_INSERT_LIBRARIES`/`LD_PRELOAD`), `PER003` (program in a temporary, Downloads or hidden location), `PER004` (`NODE_OPTIONS --require`, `BASH_ENV`, temporary folder first on `PATH`) and `PER005` (global git hooks or fsmonitor, low).
- `aeppo watch run` reports startup items that were not there at the previous run, and `--notify` announces them; they do not change the exit code.

## 0.20.0 (2026-12-08)

- `aeppo inventory` lists the MCP servers configured for AI agents (Claude Code with its per-project servers, Claude Desktop, Cursor, Windsurf, VS Code, Gemini CLI, Kiro and Codex; with `--projects`, also project `.mcp.json` and the like). No server is started. New rules: `MCP001` (started through `npx`/`uvx`/`pnpm dlx`/`pipx run` without an exact version, or from git), `MCP002` (plain http to another host), `MCP003` (secret written in the config; only key names are reported) and `MCP004` (downloads a script and pipes it to a shell). Versions pinned after a package runner are looked up in OSV.dev.

## 0.19.1 (2026-12-08)

- `aeppo inventory`: the upgrade command for a global npm package names its prefix (`npm install -g --prefix ~/.nvm/versions/node/v24.15.0 eslint@latest`). Plain `npm install -g` installs into the prefix of whichever node comes first on `PATH`, so with both Homebrew and nvm node it upgraded a different copy and the vulnerable one stayed.
- Fixed: pnpm 11 global installs were counted twice, because pnpm links each install folder from a second, hash-named folder.

## 0.19.0 (2026-12-06)

- `aeppo inventory` lists Homebrew formulae and casks from their `INSTALL_RECEIPT.json` (`brew` is not run) and notes, at low severity, those installed from a third-party tap or a local formula file (`BREW001`). OSV.dev has no Homebrew ecosystem, so their versions are not looked up.
- Fixed: `aeppo inventory --format html` failed when the verdict was `NO KNOWN ISSUES`.

## 0.18.0 (2026-12-06)

- `aeppo inventory --format html` writes a visual report: verdict, a card per source, each tool with issues (location, upgrade command, vulnerable packages linked to OSV.dev) and everything installed. No JavaScript, strict CSP, paths under home shown as `~`.

## 0.17.0 (2026-12-06)

- Rust: `AUTO004` reports procedural macros that run a program or use the network (they run at compile time and when rust-analyzer opens the project), and notes `proc-macro = true` crates at low severity. `Cargo.toml` is now read for `git` dependencies and `[patch]` entries (`DEP002`: medium, low when pinned to a full commit, high over `git://` or `http://`).
- `aeppo check`: files named `name_test.<ext>` count as tests, so fixtures such as `utf16_test.dll` beside Go tests are listed with the tests.

## 0.16.0 (2026-12-06)

- `aeppo watch run` checks the inventory (and `--projects`) and reports only what is new or fixed since the last run, keeping its history in a per-user state folder; `--notify` shows a macOS notification for new findings. `aeppo watch install` (macOS) adds a daily LaunchAgent that runs it; `uninstall` removes it and `status` shows the last checks.

## 0.15.0 (2026-12-06)

- `aeppo inventory --projects DIR` also checks the lockfiles of every project folder in `DIR` and shows, per project, the packages to upgrade and the version that fixes them.
- `aeppo inventory` also lists crates installed with `cargo install` (from `.crates2.json`) and looks up crates.io releases in OSV.dev.

## 0.14.0 (2026-12-03)

- `aeppo inventory` lists global npm and pnpm packages, pipx apps and VS Code/Cursor/VSCodium/Windsurf/Kiro extensions from their metadata files (no installed tool is run), checks every package version they contain in OSV.dev, and compares extensions with Microsoft's list of malicious extensions (`EXT001`) and flags extensions installed from a `.vsix` file (`EXT002`). One line per tool with the command that upgrades it; `--details` lists every advisory; `--offline` makes no lookups.

## 0.13.0 (2026-11-29)

- New rules for content a reviewer cannot read: `BIN001` (committed ELF, Mach-O or PE executables and shared libraries, found by their header bytes whatever their size), `OBF001` (large base64 or hex blobs in source, `high` when the file also decodes and runs code), `OBF002` (minified or packed source lines) and `SRC002` (words mixing Latin letters with lookalike Cyrillic or Greek letters). In `aeppo check`, a binary outside tests and examples makes the verdict `REVIEW`.
- HTML report: files with only low findings, and tests and examples, start folded; a click on the file header shows the code. Files with high or medium findings stay open.

## 0.12.0 (2026-11-26)

- New auto-run rules for config files that make a tool run a program from the repository: `AUTO003` (`.vscode/settings.json` pointing at a committed program, or `NODE_OPTIONS`/`LD_PRELOAD`-style terminal variables), `BLD003` (`.cargo/config.toml` rustc wrappers, linker and runner), `BLD004` (Gradle and Maven wrappers downloading from unofficial hosts), `DEP005` (`yarnPath`, Yarn plugins, `.npmrc` `node-options`/`onload-script`/`script-shell`), `DEP006` (in-tree Python build backend) and `DEP007` (`.pth` import lines). `.cargo` and `.mvn` are now entered, and Makefiles and justfiles are checked with the shell rules. `aeppo check` files them under opening, installing or building.

## 0.11.0 (2026-11-24)

- `aeppo check`: findings under test and example directories, including manifests and workflows there, belong to the tests section; strong signs of malice there make the verdict `REVIEW` instead of `DANGER` (a scanner's own detection samples no longer make it look dangerous). The HTML report shows them in violet, after the rest, with their folders closed.
- `aeppo check DIR` names the directory by its full path.
- `aeppo check`: committed credentials in test files and fixtures (a secret scanner's tests are full of fake keys) are listed with the tests; they stay masked in the HTML report.
- JS001-JS003 skip lines that lie wholly inside a multi-line template literal, so code in another language embedded in a test (for example Python's `exec(code, namespace)`) is no longer reported.

## 0.10.0 (2026-11-24)

- `aeppo check --format html` writes a visual report: verdict banner, section cards, a vulnerable-dependency table, a colour-coded tree of the scanned files, and code excerpts with the flagged lines highlighted. The page has no JavaScript and a strict Content-Security-Policy, escapes everything from the repository, and masks lines flagged as credentials. `--output FILE` writes any `check` report to a file.

## 0.9.0 (2026-11-23)

- `aeppo check REPO` vets a repository before you try it: a hardened shallow clone into a temporary directory (no hooks, submodules, LFS, symlinks, stored credentials or non-https transports), all static rules plus OSV.dev, findings grouped by when they would run (open, install, build, run, tests, dependencies), and a verdict (`DANGER`, `REVIEW`, `NO KNOWN ISSUES`; exit codes 3, 1, 0). The repository's `.aeppo.toml` and suppression comments are ignored.
- `--osv` text output ends with a per-package summary that names the one upgrade fixing every advisory with a fix (for example `tar 6.2.1 -> 7.5.21`), and recommendations of packages with several advisories name that upgrade too.
- `python -m aeppo` works (previously `python -m aeppo.cli`, which still works).

## 0.8.0 (2026-11-23)

- `--osv` (or `osv = true` in `.aeppo.toml`, or the Action's `osv` input) looks up exact versions from `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, pinned `requirements*.txt`, `Cargo.lock`, `go.mod`, `composer.lock` and `Gemfile.lock` in OSV.dev: `VULN001` for known vulnerabilities (with the first fixed version) and `MAL001` for packages listed as malicious. Off by default; without it aeppo makes no network requests.
- Split `aeppo/scanner.py` into rule modules (`findings`, `rules_python`, `rules_js`, `rules_secrets`, `rules_deps`). Findings, fingerprints and the public API (`aeppo.scanner.scan_path`, `scan_file`, `filter_findings`, `load_baseline`, `RULES`, `Finding`) are unchanged.
- Added `SECURITY.md`, `CONTRIBUTING.md` and this changelog.
- Added a PyPI publishing workflow (trusted publishing, no stored token).

## 0.7.0 (2026-11-19)

- Code rules for Go, Rust, Java/Kotlin, PHP and Ruby on a shared lexer that blanks comments and string contents: `GO001`, `RS001`, `JV001`–`JV003`, `PHP001`–`PHP003`, `RB001`–`RB003`, and `NET001` for reverse shells.
- Shell commands passed to these APIs as plain literals are checked with the shell rules (`SH001`–`SH004`) instead of being reported for existing.
- `SRC001` (Trojan Source) also checks these languages.

## 0.6.0 (2026-11-19)

- Auto-run entry points: `AUTO001` (VS Code `runOn: folderOpen`), `AUTO002` (dev container `initializeCommand`), `BLD001`/`BLD002` (`build.rs`, Gradle, Maven, MSBuild), Composer install hooks.
- Shell rules now also run on Dockerfile `RUN`, MSBuild `<Exec>`, `//go:generate`, `.envrc` and PowerShell (`iwr | iex`, `-EncodedCommand`).

## 0.5.1 (2026-11-19)

- Fixed: install instructions printed with `echo`/`printf` (`echo "curl … | sh"`) are no longer reported.

## 0.5.0 (2026-11-18)

- `.aeppo.toml` configuration (exclude, disable, min-severity, max-file-size, baseline), discovered by walking up to the repository root.
- pre-commit hook (`id: aeppo`).

## 0.4.0 (2026-11-18)

- Shell script rules `SH001`–`SH005` (download piped into an interpreter, reverse shells, encoded payloads, persistence, startup files).
- GitHub Actions rules `GHA001`–`GHA004` (pull_request_target checkout, script injection, unpinned actions, write-all).

## 0.3.3 (2026-11-18)

- Detection corpus with expected findings, and a scan-speed benchmark in CI.

## 0.3.2 (2026-11-18)

- Fixed: a bare `exec()` in JavaScript is only reported when the file uses `child_process`.

## 0.3.1 (2026-11-18)

- Scan `.mjs`/`.cjs`/`.mts`/`.cts` and Markdown (secrets only); placeholder credentials and Babel `Function(path)` visitors are no longer reported at normal severity.

## 0.3.0 (2026-11-18)

- Indirect Python calls (`__import__`, `importlib`, `getattr`), interactive shells (`PY006`), Trojan Source (`SRC001`), remote install scripts in `package.json` (`DEP004`).
- SARIF output, baselines, inline suppression, `--min-severity`, `--disable`.

## 0.2.0 (2026-11-18)

- First release: Python, JavaScript and TypeScript rules, secret patterns, dependency manifests, JSON and text output, and a composite GitHub Action.
