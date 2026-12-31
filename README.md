# aeppo

`aeppo` is a local security post for a developer's laptop. It checks a repository before you install, build or open it, with your editor or with an AI agent (`aeppo check`); it scans code, scripts, CI workflows, build files and AI agent files for risky patterns and exposed credentials (`aeppo scan`); it looks dependency versions up in [OSV.dev](https://osv.dev/) for known vulnerabilities and malicious packages (`--osv`); it lists what is already installed and what starts by itself on your machine (`aeppo inventory`, `aeppo watch`); and it can run a project's install in a throwaway Docker container with decoy credentials to see what it does (`aeppo try`). Everything runs locally; only package names and versions are sent to OSV.dev.

## Project status

**Beta.** The commands and output formats are stable enough to use, in CI too, but aeppo is below 1.0: a minor release can add rules that report new findings on code that was clean before. Pin the version you use (`pipx install aeppo==X.Y.Z`, a full commit SHA for the GitHub Action and pre-commit) and read [CHANGELOG.md](CHANGELOG.md) when you upgrade. False alarms are fixed with a regression test each; please [report them](https://github.com/emanuellzoe/aeppo/issues/new/choose) with an inert sample.

`scan`, `check` and `inventory` read files as text and never run the code they look at; only `aeppo try` runs a project, inside a container. It covers selected Python, JavaScript, TypeScript, configuration, and dependency-manifest files. Python rules match real calls using the standard-library `ast` module; Go, Rust, Java/Kotlin, PHP and Ruby rules run on a small lexer that separates code from comments and strings; JavaScript, TypeScript, secret, and dependency rules are pattern-based. Findings do not prove that code is malicious or that a credential is valid; false positives and false negatives are possible.

## Accuracy

Measured by `scripts/accuracy.py`, which CI runs on every rule change and weekly:

- **False alarms on benign code.** 18 popular repositories (11,141 files: requests, Flask, Express, axios, cobra, ripgrep, Sinatra, Laravel, nvm, Oh My Zsh, actions/checkout, Next.js Learn, the MCP reference servers, Claude Code, and the security tools Impacket, Lynis, Maltrail and TruffleHog), pinned to a commit and scanned like `aeppo check`: **0 DANGER verdicts**, 7 REVIEW, 11 with no known issues. The REVIEW verdicts point at code that really does what the rule describes (Flask and Impacket call `exec`, Sinatra calls `eval`, axios's docs package has a `postinstall` script, the MCP servers repository has a Claude Code hook), and most of the rest is test data in the security tools. CI fails when a verdict gets worse or a finding count goes up on any of them ([benchmarks/](benchmarks/)).
- **Detection.** All 104 inert malicious samples in the corpus are reported exactly as expected and all 45 benign look-alikes stay quiet; every static rule has at least one sample, and 3 documented misses are kept as samples so a fix shows up. The corpus is synthetic: it measures coverage of known techniques, not how much real-world malware aeppo would catch.

## Requirements

- Python 3.9 or later
- No runtime dependencies

## Installation

Install from [PyPI](https://pypi.org/project/aeppo/):

```bash
python3 -m pip install aeppo
# or, as an isolated command-line tool:
pipx install aeppo
```

Or clone the public repository and install locally:

```bash
git clone https://github.com/emanuellzoe/aeppo.git
cd aeppo
python3 -m pip install .
```

This installs the `aeppo` command using the package metadata in `pyproject.toml`. Check the installed version with `aeppo --version`.

Or run directly from a checkout without installing:

```bash
python3 -m aeppo scan PATH
```

## Local dashboard

Turn a saved report into an interactive, self-contained HTML dashboard:

```bash
aeppo scan ./project --format json --output report.json   # scan returns 1 when it finds issues; the report is still written
aeppo dashboard report.json --output dashboard.html

aeppo check owner/repo --format json --output check.json
aeppo dashboard check.json --output check.html             # verdict, and findings grouped by when they would run

aeppo inventory --format json --output inventory.json
aeppo dashboard inventory.json --output inventory.html     # verdict, findings, and what was checked

aeppo dashboard --watch --output watch.html                # aeppo watch's latest check, its history and the startup items it watches
```

Open the page in your browser. It shows severity totals, searchable findings, severity and rule filters, and a detail pane with the reported file or location, line, category, confidence and recommendation. A `check` report adds its verdict and a section filter, and lists findings in `aeppo check`'s order: what runs on its own (opening the folder, opening it with an AI agent, installing, building) before running its code, tests, dependencies, CI and committed credentials. An `inventory` report adds its verdict and a table of the sources that were checked. When findings are in more than one place, a "Where the findings are" table counts them per place, most severe first: per repository or top-level folder for a `scan` (so scanning a folder of projects gives one row per project), per tool, project or credential for `inventory` and `--watch`. Selecting a row lists only its findings. `--watch` reads `last.json` and `history.jsonl` from aeppo watch's state folder (or `AEPPO_STATE_DIR`) and adds the history of checks, newest first, and the startup items being watched. Paths under your home folder are shown as `~`. With no `--output`, it writes `aeppo-dashboard.html` in the current directory. Dashboard generation returns 0 on success (even when the report contains findings), or 2 for invalid input or an output error.

This is a **read-only report viewer**, not a scanner or a background service. It does not open the files named in findings, run project code, start a server, or load remote scripts, fonts or styles. Filtering runs locally in the browser. An empty report means no findings were recorded, not that a project is safe. Keep the JSON and HTML private if the report contains sensitive information; the dashboard does not redact report text.

## Usage

```bash
aeppo scan PATH
aeppo scan PATH --format json
aeppo scan PATH --format sarif --output aeppo.sarif
aeppo scan PATH --min-severity medium
aeppo scan PATH --baseline aeppo-baseline.json
aeppo scan PATH --exclude '**/generated/**' --max-file-size 524288
aeppo scan PATH --disable GHA003 --disable SH005
aeppo scan app.py scripts/deploy.sh   # several files or directories at once
aeppo scan PATH --osv                 # also check lockfile dependencies in OSV.dev
aeppo check owner/repo                # vet a GitHub repository before trying it (see below)
aeppo try ./project                   # run its install in a Docker sandbox with decoy credentials (see below)
```

aeppo scans `.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`, `.go`, `.rs`, `.java`, `.kt`, `.kts`, `.php`, `.phtml`, `.rb`, `.rake`, `.gemspec`, `Gemfile`, `Rakefile`, shell scripts (`.sh`, `.bash`, `.zsh`, `.ksh`, `.ps1`, `.envrc`, and extensionless files with a shell shebang), files that run automatically when a repository is opened, built or installed (`.vscode/tasks.json`, `devcontainer.json`, `Dockerfile`/`Containerfile`, `build.rs`, `composer.json`, Gradle and Maven builds, MSBuild project files, `//go:generate` in `.go` files), GitHub Actions workflows (`.github/workflows/*.yml`) and `action.yml` files, Markdown (`.md`, `.markdown`, `.mdx`; secret rules only), `.yaml`, `.yml`, `.toml`, `.json`, `.ini`, `.cfg`, `.env` and any `.env.*` file (such as `.env.local` or `.env.staging`), `requirements.txt`, and `package.json`. It skips hidden directories and common generated/vendor directories without descending into them, folders tagged as caches with a standard `CACHEDIR.TAG` (build output such as Cargo's `target/`), and, when the target is a git repository, untracked files that git ignores (local build output, `.env` files). Files that are committed are always scanned, even when a `.gitignore` pattern matches them. A symbolic link to a file outside the scan target (for example to `~/.ssh/id_rsa` in a downloaded archive) is never read; it is listed as a warning instead. To list ignored files git is run with every way to start a program from repository settings turned off (`core.fsmonitor`, hooks), so scanning never runs repository code; `--include-ignored` scans everything. `--exclude` accepts a relative path glob and may be repeated. Files larger than 1 MiB are skipped by default; override the limit with `--max-file-size BYTES`. A file that cannot be read is skipped with a warning on standard error instead of stopping the scan.

Worms such as the PolinRider campaign commit or force-push their loader to every branch they can reach, keeping the original author and date, so the checked-out files can look clean while other branches are not. `--branches` reads the tip of every local branch, remote-tracking branch and tag straight from git's object database (`git diff-tree` against the checked-out commit, then `git cat-file --batch`): nothing is checked out and no hook, filter or fsmonitor runs. Only files that differ from the checked-out commit are read, and only JavaScript/TypeScript sources and configs, `.vue`/`.svelte`/`.astro` files, `.vscode/tasks.json` and font or image files, with the infection rules (`MAL002`, `OBF003`, `BIN002`). Each infected version is reported once, at the first branch that carries it, with a count of the others. In a partial clone, file contents that were never downloaded are skipped and counted, never fetched (this needs git 2.44 or later; older git skips partial clones). At most 256 MB of changed files are read per repository.

| Option | Effect |
|---|---|
| `--format text\|json\|sarif` | Output format (default `text`) |
| `--output FILE` | Write the report to `FILE` instead of standard output |
| `--min-severity low\|medium\|high` | Report only findings at or above this severity (default `low`) |
| `--baseline FILE` | Ignore findings already recorded in a JSON report (see below) |
| `--disable RULE` | Turn off a rule ID; may be repeated. Unknown IDs are an error |
| `--config FILE` / `--no-config` | Use a specific settings file, or ignore `.aeppo.toml` (see below) |
| `--osv` | Look up lockfile dependency versions in OSV.dev (see [below](#known-vulnerable-and-malicious-dependencies)) |
| `--skip-unsupported` | Skip file arguments aeppo cannot scan instead of failing (used by the pre-commit hook) |
| `--include-ignored` | Also scan untracked files git ignores and `CACHEDIR.TAG` folders |
| `--branches` | In a git repository, also check every other local branch, remote-tracking branch and tag for infected files (`MAL002`, `OBF003`, `BIN002`); see below |

Text output includes the path, line number, rule ID, severity, confidence, category, explanation, and recommendation. JSON output is an array of findings with `path`, `line`, `rule_id`, `message`, `severity`, `confidence`, `category`, `recommendation`, and `fingerprint` fields. SARIF output follows SARIF 2.1.0 and can be uploaded to GitHub code scanning.

Exit codes:

- `0`: scan completed with no findings (after severity, suppression, and baseline filtering)
- `1`: scan completed and findings were reported
- `2`: target could not be scanned, arguments were invalid, the config/baseline/output file could not be used, or `--osv` could not reach OSV.dev (the report of the other rules is still printed)

## Configuration file

Put project settings in `.aeppo.toml` so every run (CLI, pre-commit, GitHub Action) uses the same ones:

```toml
exclude = ["tests/fixtures/**", "vendor/**"]   # relative path globs
disable = ["SH005"]                            # rule IDs to turn off
min-severity = "medium"                        # low | medium | high
max-file-size = 1048576                        # bytes
baseline = "aeppo-baseline.json"               # relative to this file
osv = true                                     # same as --osv
```

aeppo looks for `.aeppo.toml` starting from the scanned directory and moving up to the repository root (the first directory containing `.git`). When several paths or individual files are given, as pre-commit does, the search starts from the current directory. Use `--config FILE` to choose a file or `--no-config` to ignore it.

- Command-line options win: `--min-severity`, `--max-file-size`, and `--baseline` replace the file's values, while `--exclude` and `--disable` add to them.
- Exclude globs are matched against paths relative to the scanned directory, or against the path as given for file arguments. Keep the file at the repository root and scan from there.
- Unknown keys, unknown rule IDs, and invalid values are errors (exit code 2), so a typo cannot silently turn a setting off.
- Python 3.11+ reads the file with `tomllib`. Python 3.9 and 3.10 use a built-in parser for top-level keys with strings, integers, booleans, and arrays, so aeppo still has no runtime dependencies.

## pre-commit

Scan staged files before every commit with [pre-commit](https://pre-commit.com/). Add this to `.pre-commit-config.yaml` (pin `rev` to a release commit SHA):

```yaml
repos:
  - repo: https://github.com/emanuellzoe/aeppo
    rev: 92f8b20938384da9e3144dc7167e0b95088b526b  # v0.31.0
    hooks:
      - id: aeppo
```

The hook passes the staged files to `aeppo scan --skip-unsupported`, so files aeppo does not understand are skipped. It reads the repository's `.aeppo.toml`, and a finding blocks the commit until it is fixed, suppressed with `aeppo: ignore[RULE]`, or recorded in a baseline.

## Suppressing reviewed findings

After reviewing a finding, silence it with a comment on the same line or on the line above:

```python
subprocess.run(command, shell=True)  # aeppo: ignore[PY003]

# aeppo: ignore-next-line[SEC001]
EXAMPLE_KEY = "..."
```

`aeppo: ignore` without a rule list covers every rule on that line. Prefer listing rule IDs so new kinds of findings on the same line are still reported. The comment works in any scanned file that allows comments (`#`, `//`, and so on).

## Baselines

To adopt aeppo in an existing repository without fixing every historical finding first, record the current findings and pass them back on later runs:

```bash
aeppo scan . --format json --output aeppo-baseline.json
aeppo scan . --baseline aeppo-baseline.json
```

Findings are matched by path, rule ID, and a fingerprint of the whitespace-normalized source line, so they stay matched when surrounding lines move. Editing the flagged line or adding a new finding makes it reported again. Review the baseline file before committing it, because it records where secrets were found (but not the secret values).

## Checking a repository before trying it

Stars, forks and contributors do not make a repository safe to clone and run. `aeppo check` looks at a repository the way a backdoor would use it: what runs when you open it, install it, build it or run it.

```bash
aeppo check owner/repo                              # GitHub shorthand
aeppo check https://github.com/owner/repo           # any https:// git URL (GitLab, Codeberg, ...)
aeppo check https://github.com/owner/repo --ref v2.0
aeppo check ./already-cloned-repo                   # a local directory, scanned in place
aeppo check owner/repo --format json
aeppo check owner/repo --format html --output report.html   # visual report, open it in a browser
aeppo check owner/repo --no-osv                     # no network use besides the clone
aeppo check owner/repo --reputation                 # also ask GitHub how old the account and repository are
```

1. **Safe clone.** The repository is cloned with `--depth 1` into a temporary directory that is deleted afterwards. Hooks, submodules, Git LFS, symbolic links (checked out as plain files), stored credentials, and every transport except `https` are turned off.
2. **Scan.** All static rules run, and lockfile dependencies are looked up in OSV.dev (as with `--osv`). The repository's own `.aeppo.toml` and `aeppo: ignore` comments are ignored, because whoever wrote the repository controls them.
3. **Report.** Findings are grouped by the moment they would run on your machine: opening the folder (VS Code tasks, dev containers, `.envrc`), installing dependencies (`package.json` scripts, `setup.py`, Composer hooks), building (`build.rs`, Gradle, Maven, MSBuild, Dockerfile, `go generate`), running its code, running its tests and examples, and its dependencies. GitHub Actions findings and committed credentials are listed separately because they put the project at risk, not you.
4. **Verdict.**

| Verdict | When | Exit code |
|---|---|---|
| `DANGER` | A strong sign of malicious behaviour (`MAL001`, `MAL002`, `OBF003`, `NET001`, `SH002`, `SH003`, `PY006`, `AGT004`) outside tests and examples, or a high-severity finding in something that runs on open, install or build | `3` |
| `REVIEW` | A medium- or high-severity finding in its code, install, build, open or dependency sections, or a strong sign of malicious behaviour in its tests and examples | `1` |
| `NO KNOWN ISSUES` | Nothing above. Other findings in tests and examples, CI workflows and committed credentials are listed but do not change the verdict | `0` |

Everything under a test or example directory (`tests/`, `spec/`, `fixtures/`, `examples/`, ...) and test files such as `*_test.go` belong to the tests section, including manifests, workflows and committed credentials there (`tests/fixtures/package.json` does not run when you install the project). Vulnerable dependencies keep their own section wherever the lockfile is.

### Repository reputation (`--reputation`)

Fake job-interview and "coding test" repositories usually come from accounts made days earlier, with history dated back to look established. `--reputation` asks the GitHub API three questions, sending only the owner and repository name and no token: the repository, its owner, and its latest 100 commits. The report gets a section with the owner's and repository's creation dates and stars, and these findings:

| Rule | What it reports |
|---|---|
| `REP001` | The owner's account (or organization) was created less than 30 days ago (medium) |
| `REP002` | The repository was created less than 14 days ago (low) |
| `REP003` | Commits by the owner are dated before the owner's account existed: the dates were set by hand (medium) |
| `REP004` | Commits are dated in the future (low) |

They are signals, not proof, so they make a check say `REVIEW`, never `DANGER`. A repository transferred to a newer organization is not reported as backdated, because its old commits were written by other accounts. Unauthenticated requests are limited by GitHub to 60 an hour; if the API cannot answer, the section says `NOT CHECKED` and the verdict covers the rest. Local folders and other hosts are not looked up.

Exit code `2` means the check could not run (invalid URL, clone failed, git missing). If OSV.dev cannot be reached, the dependency section says `NOT CHECKED` and the verdict covers the other sections only.

### Visual report

`--format html` writes a single self-contained page: the verdict banner, a card per section coloured by its worst finding, a table of vulnerable dependencies with the upgrade that fixes them, and a tree of every scanned file (red: high, yellow: medium or low, violet: findings only in tests and examples, green: scanned with nothing found). Tests and examples are listed after the rest and their folders start closed, so the code that can run on your machine comes first. Each file with findings shows the lines around them, with the flagged lines highlighted and the explanation and recommendation underneath. Files with high or medium findings open with their code shown; files with only low findings, and tests and examples, start folded (click the file header to show the code), so a large report stays readable.

The page is safe to open even when the repository is hostile: every value from the repository is HTML-escaped, the page contains no JavaScript, and its Content-Security-Policy allows nothing but its own stylesheet. Lines flagged as committed credentials are replaced with a placeholder, so the report can be shared.

`NO KNOWN ISSUES` is not a guarantee. aeppo finds known risky patterns in text; new or obfuscated malware, a malicious dependency that no database lists yet, or harm done at run time can all be missed. Install and run code you do not trust in a disposable VM or container.

## Checking what is already installed

```sh
aeppo inventory              # global packages, Homebrew, editor extensions, MCP servers, what starts by itself, credentials on disk
aeppo inventory --details    # every advisory and the package that has it
aeppo inventory --projects ~/code   # also every project folder in ~/code, from its lockfiles
aeppo inventory --offline    # only list what is installed; no lookups
aeppo inventory --format json --output inventory.json
aeppo inventory --format html --output inventory.html   # visual report, open it in a browser
aeppo inventory --format sarif --output inventory.sarif # for a SARIF viewer, such as the SARIF Viewer extension for VS Code
```

`aeppo inventory` lists the tools installed on this machine and checks every package version they contain, including dependencies, in OSV.dev. It reads metadata files only (plus npm's own entry files, as text, for `NPM001`) and never runs an installed tool:

| Source | Read from |
|---|---|
| npm global packages | `package.json` of each package and of every package under its `node_modules`, in the npm prefix (`NPM_CONFIG_PREFIX`, Homebrew, `/usr/local`, nvm, Volta, fnm) |
| pnpm global packages | `pnpm-lock.yaml` of each global install (`PNPM_HOME`) |
| pipx apps | `*.dist-info/METADATA` in each pipx virtual environment (`PIPX_HOME`) |
| `cargo install` crates | cargo's own record, `.crates2.json` (`CARGO_HOME`); only crates.io releases are looked up, and cargo keeps no record of their dependencies |
| Homebrew formulae and casks | `INSTALL_RECEIPT.json` in the Cellar and Caskroom (`HOMEBREW_PREFIX`, `/opt/homebrew`, `/usr/local`, Linuxbrew); listed, not looked up (OSV.dev has no Homebrew ecosystem), and checked for where they came from |
| Projects (`--projects DIR`) | Every lockfile `aeppo scan --osv` reads, in each folder of `DIR` (or in `DIR` itself when it has a lockfile at its top); `node_modules`, virtual environments and hidden folders are skipped |
| MCP servers of AI agents | `~/.claude.json` (including its per-project servers), Claude Desktop's `claude_desktop_config.json`, `~/.cursor/mcp.json`, Windsurf's `mcp_config.json`, VS Code's user `mcp.json`, `~/.gemini/settings.json`, `~/.kiro/settings/mcp.json` and `~/.codex/config.toml`; with `--projects`, also `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` and the like in each project. No server is started. A version pinned after `npx`, `uvx`, `pnpm dlx` or `pipx run` is looked up in OSV.dev |
| Startup items | launchd plists in `~/Library/LaunchAgents`, `/Library/LaunchAgents` and `/Library/LaunchDaemons`; systemd user units (`~/.config/systemd/user`) and XDG autostart entries (`~/.config/autostart`). Nothing is loaded |
| Shell startup files | `~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.zlogout`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, fish's `config.fish` (and `ZDOTDIR`); read as text, never sourced |
| Global git config | `~/.gitconfig` and `~/.config/git/config`, and the hooks in the folder `core.hooksPath` names |
| Running processes (macOS and Linux) | Node.js, Bun and Deno processes that run inline code (`node -e`, `--eval`, `-p`, `deno eval`) with no terminal attached, read from `/proc` on Linux and from `/bin/ps` on macOS (run without a shell). The inline code is never shown or stored |
| Credentials on disk | SSH private keys in `~/.ssh` (is there a passphrase?), NEAR (`~/.near-credentials`) and Solana (`~/.config/solana`) keys, and the token files of npm, PyPI, AWS, git (`~/.git-credentials`), netrc, GitHub CLI, cargo, RubyGems, Kubernetes, Docker, Vercel, Google Cloud and Terraform; tokens written in shell startup files; with `--projects`, `.env` files at the top of each project. Only where they are, what kind and how many are reported, never a value |
| VS Code, VS Code Insiders, VSCodium, Cursor, Windsurf and Kiro extensions | `extensions.json` (or each extension's `package.json`), without versions marked obsolete |

The report gives one line per installed tool with known issues, worst first, with where it is installed and the command that upgrades it (for a project, the packages to upgrade and the version that fixes them) (`npm install -g --prefix PREFIX NAME@latest`, naming the npm prefix that holds this copy so the upgrade lands there even when another node is first on `PATH`; `pnpm add -g NAME@latest`, `pipx upgrade NAME`, `cargo install --locked NAME`, or `brew upgrade node` for the npm that ships with Homebrew's node). Paths under your home directory are shown as `~`. `--format html` writes a self-contained page with the same safeguards as the `check` report (no JavaScript, a strict Content-Security-Policy, everything escaped): the verdict, a card per source, each tool with issues with its upgrade command and a table of vulnerable packages linked to OSV.dev, and the full list of what is installed. `--format sarif` writes SARIF 2.1.0 with one result per finding, pointing at the file or folder it is about (an SSH key, a token file, the folder of an extension or a global package) and with a fingerprint that stays the same between runs. Paths under your home folder are relative to a `HOME` base whose location is left out, so the file does not carry your user name; when a viewer asks where `HOME` is, point it at your home folder. The verdict and exit code follow `aeppo check`: `DANGER` (3) for a malicious package or extension, `REVIEW` (1) for medium or high advisories or an extension installed from a `.vsix` file, `NO KNOWN ISSUES` (0), and 2 when OSV.dev cannot be reached.

Only package names, ecosystems and versions are sent to OSV.dev. Credential values are never read into a report: aeppo reports where a credential is, its kind and a count. Values of environment variables and headers in MCP configs are never shown or sent; MCP003 names only the keys. Editor extensions are compared with the list of malicious extensions that Microsoft publishes for VS Code (`https://main.vscode-cdn.net/extensions/marketplace.json`, downloaded without sending anything about this machine). `--offline` does neither.

| Rule | What it reports |
|---|---|
| `EXT001` | Installed editor extension on the marketplace's malicious list |
| `EXT002` | Editor extension installed from a `.vsix` file rather than the marketplace |
| `BREW001` | Homebrew formula or cask installed from a third-party tap or a local formula file (low: third-party taps are not reviewed by Homebrew's maintainers) |
| `MCP001` | MCP server started through `npx`, `bunx`, `pnpm dlx`, `uvx` or `pipx run` without an exact version, or from a git URL: each start of the agent can download and run a new release (medium) |
| `MCP002` | MCP server reached over plain `http://` on another host (medium) |
| `MCP003` | MCP server config with a secret written in it, such as an `env` or header value named like a token or key (low; only the key names are reported) |
| `MCP004` | MCP server that runs a shell command downloading a script and piping it to a shell (high) |
| `PER001` | A launch item, startup entry, shell startup file, global git hook or git command setting that downloads code and runs it (`curl … \| sh`, `eval "$(curl …)"`, `source <(curl …)`, `base64 -d \| sh`) (high) |
| `PER002` | Shell startup file that replaces `sudo`, `su`, `doas`, `passwd`, `login` or `security` with an alias or function, or sets `DYLD_INSERT_LIBRARIES`/`LD_PRELOAD` (high). `alias sudo='sudo '` and aliases that only add flags are not reported |
| `PER003` | Launch item or startup entry whose program is in a temporary or shared folder, `~/Downloads`, `~/Library/Caches`, or is a hidden file (medium) |
| `PER004` | Shell startup file that sets `NODE_OPTIONS` to `--require`/`--import` a module, sets `BASH_ENV`, or puts a temporary folder first on `PATH` (medium) |
| `NPM001` | npm's own `lib/cli.js`, `bin/npm-cli.js` or `bin/npx-cli.js` is over 32 KB, has a line over 1000 characters, code hidden after padding or a campaign marker: malware appends its loader there so it runs on every npm command (high, `DANGER`) |
| `PROC001` | Node.js, Bun or Deno running inline code (`node -e`, `--eval`, `-p`, `deno eval`) with no terminal attached, the way the PolinRider loader keeps running after it is started; medium, or high (`DANGER`) when the code starts programs, evaluates or decodes data, uses the network, or is 500+ characters. The message gives the pid, parent and what the code does, never the code |
| `PER005` | Global git config with `core.hooksPath` or a `core.fsmonitor` command, which run in every repository (low) |
| `CRED001` | Credential stored in plain text in a known file, a secret-looking value in a shell startup file, or secret-looking values in a project `.env` (low: this is what an infostealer copies) |
| `CRED002` | Private key without a passphrase or encryption: SSH keys, Solana keypairs, NEAR mainnet keys (medium) |
| `CRED003` | Credential file readable by other users of the machine (medium) |
| `CRED004` | Token of a known format (GitHub, AWS, OpenAI, Anthropic, Stripe, Slack, Google) written in a shell startup file (medium) |

### Watching for new issues

```sh
aeppo watch run --projects ~/code      # check once; report only what is new or fixed since the last check
aeppo watch install --projects ~/code  # run it every day at 09:00 and notify you (--hour, --minute); macOS, Linux, Windows
aeppo watch status                     # the schedule and the last checks
aeppo watch uninstall                  # remove the schedule; the history is kept
```

`aeppo watch run` runs the same checks as `aeppo inventory`, keeps the result in a per-user folder (`~/Library/Application Support/aeppo/watch` on macOS, `$XDG_STATE_HOME/aeppo/watch` elsewhere, or `AEPPO_STATE_DIR`), and prints only the findings that are new since the previous run, plus how many were fixed. It also lists startup items (launch agents and daemons, systemd user units, autostart entries) that were not there at the previous run, even when they have no finding, because a new one is how software, wanted or not, makes itself start again; with `--notify` they are announced too. They do not change the exit code. The first run records the current findings as the starting point. Its exit code reflects the new findings only (3, 1 or 0). With `--notify`, a new finding of medium severity or above shows a macOS notification; its text is passed to `osascript` as arguments, never as script code.

`aeppo watch install` is the only command that changes your system's schedule, and only when you run it. None of it needs administrator rights, and each schedule runs `python -I -m aeppo watch run --notify` (isolated mode, so nothing from another working directory is imported):

| System | What it creates | Notifications |
|---|---|---|
| macOS | `~/Library/LaunchAgents/dev.aeppo.watch.plist`, loaded with `launchctl`; runs from aeppo's state folder, output in `watch.log` there | macOS notification (`osascript`) |
| Linux | a systemd user timer: `~/.config/systemd/user/aeppo-watch.service` and `.timer` (`Persistent=true`, so a check missed while the machine was off runs at the next start), enabled with `systemctl --user`; output in `watch.log` in the state folder | `notify-send`, when installed |
| Windows | a Task Scheduler task `aeppo-watch` (`schtasks /SC DAILY`) | none; read `aeppo watch status` or `aeppo dashboard --watch` |

If systemd is not running for your user (some containers and WSL setups), the unit files are removed again and a cron line is printed instead. Other systems get a cron line to add yourself and nothing changes. `aeppo watch uninstall` removes the schedule and keeps the history; `aeppo watch status` shows whether it is installed and the last checks.

## Trying a project in a sandbox

```sh
aeppo try ./project                  # run its install (npm or Python) in a throwaway container and report what it did
aeppo try ./project --cmd "npm run build"  # install, then also run a command
aeppo try ./project --format json --timeout 120
```

`aeppo try` needs Docker (Docker Desktop on macOS and Windows). It is the dynamic counterpart of `aeppo check`: instead of reading the code, it runs the install where nothing is at stake and watches it.

1. **Fetch, network on, nothing from the project runs.** The project folder is mounted read-only and copied into a Docker volume, and its dependencies are downloaded with scripts disabled: `npm ci --ignore-scripts` when there is a lockfile, `npm install --ignore-scripts` otherwise (the project's `.npmrc` is set aside), or, for the plain `name==version` requirements of `pyproject.toml` and `requirements*.txt`, wheels with `pip download --only-binary=:all:` and, for packages that have no wheel, their source release straight from PyPI with its SHA-256 checked. Dependencies are followed through the metadata in those files (and the `install_requires` text of old source releases), so nothing is built while the network is on; local paths, URLs and git links are left to the next step.
2. **Run, network off.** A second container with `--network none` and no host folder runs the install scripts (`npm rebuild` and `prepare`, or `pip install --no-index .`) and then your `--cmd` if you gave one (a folder that is neither an npm nor a Python project runs only `--cmd`), as an unprivileged user named `dev` on a host named `dev-laptop`, with `/tmp` limited to 512 MB, under `strace` started as root, so the traced code can neither read nor change the trace. Decoy credentials with fresh random values wait in the home folder (AWS, SSH key, Solana and NEAR wallets, GitHub CLI, browser passwords) and in the environment (`NPM_TOKEN`, `GITHUB_TOKEN`). DNS queries go to a resolver that never answers, so the names the code tried to reach are still recorded.
3. **Report.** The trace is written to a 300 MB tmpfs, so a project that floods system calls cannot fill your disk; when it fills up, the report says so (`TRY010`) instead of calling the run clean. Which decoys were read or sent (also as a 12-character piece or base64), which known credential locations it looked for even when they do not exist (SSH keys, cloud and developer tokens, wallets, browser profiles, keychains, chat sessions, shell history), which processes it left running, which hosts and addresses it tried and which package's install script tried them, which download tools it ran, which startup files it changed and the lines it added to them (from the trace and `docker diff`), and the last lines of its output with terminal control characters removed. Both containers and the volume are removed afterwards unless you pass `--keep`.

| Rule | What it reports |
|---|---|
| `TRY001` | A decoy credential file was read (high, `DANGER`) |
| `TRY002` | A decoy value appeared in network traffic or a command line (high, `DANGER`) |
| `TRY003` | A DNS lookup or connection was attempted while the network was off (medium) |
| `TRY004` | `curl` or `wget` with a URL, `nc`, `socat`, `ssh`, decoding with `base64 -d` or `openssl enc -d`, or a download-and-run command (medium); version and help checks are not reported |
| `TRY005` | A shell startup file, `~/.ssh/authorized_keys`, `~/.gitconfig` or a file in `/etc` was changed (medium) |
| `TRY006` | A credential folder (`~/.ssh`, `~/.aws`, wallet folders) was listed (medium) |
| `TRY007` | A file the install wrote in `/tmp` was made executable and run (medium) |
| `TRY008` | Three or more credential locations of at least two kinds were looked for, existing or not (high, `DANGER`); fewer are reported as `TRY006` |
| `TRY009` | A process was still running after the install finished (medium) |
| `TRY010` | The install made more system calls than the trace can hold (300 MB), so what came after was not recorded; flooding the tracer can hide what follows (medium) |

The verdict is `DANGER` (exit code 3) for `TRY001`, `TRY002` and `TRY008`, `REVIEW` (1) for any other medium finding, `NOTHING SUSPICIOUS SEEN` (0) otherwise, and 2 when it could not run. The sandbox image (`aeppo-try:<hash>`: Node.js 22, Python 3, curl, wget and git on Debian, about 580 MB) is built on first use from a base image pinned by digest; images from older recipes are removed when a new one is built.

What it cannot see: code that waits, checks the date, or notices the container or the tracer (`strace` shows in `/proc/self/status`) and stays quiet; harm that needs the network to unfold; and anything that happens only when the project's code is used later rather than installed. A clean run lowers the risk, it does not remove it.

## Known-vulnerable and malicious dependencies

`aeppo scan PATH --osv` reads the exact versions pinned in lockfiles and looks them up in [OSV.dev](https://osv.dev/), which aggregates the GitHub Advisory Database, PyPA, RustSec, the Go vulnerability database, RubySec and the [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) feed.

| Ecosystem | Files read |
|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (classic and Berry), `pnpm-lock.yaml` (v5 to v9) |
| PyPI | `poetry.lock`, `uv.lock`, `requirements*.txt` and `requirements/*.txt` (only `name==version` pins) |
| crates.io | `Cargo.lock` |
| Go | `go.mod` `require` directives, after `replace` (`go.sum` also lists versions that are not used) |
| Packagist | `composer.lock` |
| RubyGems | `Gemfile.lock` (`GEM` section) |

| ID | Detection | Severity |
|---|---|---|
| `VULN001` | A pinned version is affected by a published advisory. The message names the advisory and CVE, and the recommendation names the first fixed version | From the advisory: GitHub severity or the CVSS v3 score (critical and high are reported as `high`); `medium` when the advisory gives none; `low` for informational RustSec notices such as `unmaintained` |
| `MAL001` | A pinned version is listed as malicious (`MAL-` advisories) | Always `high` |

- **What is sent:** only the ecosystem, package name and version of each locked dependency, to `api.osv.dev`. Nothing else leaves the machine. Without `--osv` (or `osv = true`) aeppo makes no network requests. Packages from workspaces, local paths, git and URL sources are not sent, but private registry packages listed in a lockfile are; do not use `--osv` if their names are confidential.
- **Cache:** full advisory records are cached in `~/.cache/aeppo/osv` (`$XDG_CACHE_HOME` or `$AEPPO_CACHE_DIR` override it) and refetched when OSV reports a newer revision. Every scan still asks OSV which advisories apply, so newly published ones are reported the next time you scan.
- **Summary:** text output ends with one line per affected package version: the number of advisories by severity, the lockfile locations, and the single upgrade that fixes every advisory with a listed fix (for example `tar 6.2.1 (npm): 12 advisories (1 critical, 8 high, 3 medium) -> upgrade to 7.5.21 or later`). Malicious packages are listed first. When a version has several advisories, each finding's recommendation also names that upgrade.
- **Findings** point at the lockfile line of the package and work with `--min-severity`, `--disable`, baselines and SARIF like other rules. Their fingerprint is the package, version and advisory, so upgrading the package clears the finding from a baseline match. Lockfiles cannot carry suppression comments; use a baseline or `--disable` instead.
- Lockfiles are read up to 64 MiB regardless of `--max-file-size`; `node_modules` and hidden directories are skipped.
- A version range in `package.json`, `pyproject.toml` or an unpinned `requirements.txt` line is not checked, because the installed version is not known. Commit a lockfile to have it checked.
- An advisory matching a version does not mean the vulnerable code is reachable from the project; review the advisory before treating it as exploitable.

## GitHub Action

Add aeppo to a workflow after checking out the repository:

```yaml
name: Security scan
on:
  pull_request:
permissions:
  contents: read
jobs:
  aeppo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: emanuellzoe/aeppo@92f8b20938384da9e3144dc7167e0b95088b526b # v0.31.0
        with:
          path: .
          format: json
          exclude: |
            **/generated/**
          max-file-size: "1048576"
          min-severity: low
          fail-on-findings: "true"
```

Both actions are pinned to full commit SHAs; verify the source and update the pins deliberately when upgrading. Release commits are listed on the [releases page](https://github.com/emanuellzoe/aeppo/releases). The action runs the scanner on the GitHub runner, does not execute scanned code, and requires only repository read permission. Findings fail the job by default; set `fail-on-findings: "false"` to report findings without failing the job.

| Input | Default | Description |
|---|---|---|
| `path` | `.` | File or directory to scan |
| `format` | `text` | `text`, `json`, or `sarif` |
| `exclude` | | Newline-separated relative path globs |
| `max-file-size` | `1048576` | Skip larger files (bytes) |
| `min-severity` | `low` | `low`, `medium`, or `high` |
| `baseline` | | JSON baseline written by `aeppo scan --format json` |
| `output-file` | | Write the report to this file instead of the log |
| `fail-on-findings` | `true` | Fail the job when findings are reported |
| `osv` | `false` | `"true"` checks lockfile dependencies in OSV.dev (`VULN001`, `MAL001`); needs network access from the runner |
| `python-version` | `3.12` | Python used to run aeppo |

### Uploading results to GitHub code scanning

Write SARIF to a file and upload it so findings appear as code scanning alerts and pull-request annotations. Uploading needs `security-events: write`; `if: always()` uploads even when findings fail the scan step.

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  aeppo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: emanuellzoe/aeppo@92f8b20938384da9e3144dc7167e0b95088b526b # v0.31.0
        with:
          format: sarif
          output-file: aeppo.sarif
      - uses: github/codeql-action/upload-sarif@33d7b85da1a04171e211befe2c739303b9a4c066 # v4.39.3
        if: always()
        with:
          sarif_file: aeppo.sarif
```

SARIF locations are written relative to the working directory, which is the repository root on GitHub runners.

## Current rules

| ID | Detection | Notes |
|---|---|---|
| `PY001` | `os.system(...)` or `os.popen(...)` call, including aliases, `__import__("os")`, `importlib.import_module("os")`, and `getattr(os, "system")` | Matched on the syntax tree; comments and strings are ignored |
| `PY002` | Call to the built-in `eval(...)` or `exec(...)` | Method calls such as `model.eval()` are not reported |
| `PY003` | `subprocess` call with `shell=True`, `getoutput`/`getstatusoutput`, or a shell argument list such as `["sh", "-c", command]` whose command is not a literal | Running a script file or a literal `-c` command is not reported |
| `PY004` | `pickle`/`dill` `load`, `loads`, or `Unpickler` | Unsafe only when the data is untrusted |
| `PY005` | `yaml.load`/`load_all` without a safe loader, or `yaml.unsafe_load` | `SafeLoader`/`CSafeLoader` and `yaml.safe_load` are not reported |
| `PY006` | Interactive shell: `subprocess` with `["/bin/sh", "-i"]`, or `pty.spawn` of a shell | Common reverse-shell and backdoor shape |
| `JS001` | `eval(` call, or `eval` passed as a callback such as `.then(eval)` | Method calls named `eval` are not reported |
| `JS002` | `exec(`/`execSync(` called bare, on `child_process`, on a `child_process` alias, or on `require('child_process')`; `spawn`/`execFile` of a shell with `-c` and a non-literal command | A bare `exec(` is reported only in files that mention `child_process`, so local helpers named `exec` are not reported. `RegExp.prototype.exec` and method definitions named `exec` are not reported either |
| `JS003` | `Function(...)` with or without `new`, or `setTimeout`/`setInterval` with a string argument | Type annotations such as `cb: Function` and methods named `Function` (Babel visitors) are not reported |
| `SRC001` | Bidirectional Unicode control characters in Python, JavaScript, TypeScript, Go, Rust, Java/Kotlin, PHP or Ruby source ([Trojan Source](https://trojansource.codes/)) | Data files such as translations are not checked; suppress intended uses inside string literals |
| `SRC002` | A word in source code mixing Latin letters with lookalike Cyrillic or Greek letters (`pаypal` with a Cyrillic `а`) | Plain non-Latin text is not reported; the message shows the lookalike's code point |
| `BIN001` | Committed executable or shared library (ELF, Mach-O, PE, Node native addon), recognized by its header bytes, at any size | Java class files, archives and images are not reported |
| `OBF001` | Base64 or hex blob of 400+ characters in source code; `high` when the same file decodes data and runs code | Image, font and source-map `data:` URIs are skipped; one finding per file |
| `BIN002` | A font or image file (`.woff2`, `.ttf`, `.png`, `.jpg`, ...) whose first 4 KB are text: no NUL bytes, mostly printable; `high` when the text looks like code. Malware campaigns ship loaders as `public/fonts/fa-solid-400.woff2` | Git LFS pointer files and SVG are not reported |
| `OBF003` | Code after 150+ spaces or tabs on one line, in any code or config file, which pushes it out of view in editors and diffs (how the PolinRider campaign appends its loader to `next.config.js`, `postcss.config.js` and similar) | Alignment padding below 150 characters and trailing whitespace are not reported; one finding per file |
| `MAL002` | A marker of a known malware campaign in a code or config file: the PolinRider tag `global['!']='4-1928'` and its siblings, its string table name, and its `global['r']=require` prelude | Markdown is not checked, so write-ups about the campaign stay quiet |
| `OBF002` | Minified or packed source line (2000+ characters in Python, shell and other languages; 5000+ and `low` in JavaScript) | Long lines that are mostly one string or data table are skipped; one finding per file |
| `SEC001` | AWS access key ID pattern beginning with `AKIA` | Does not validate the key or determine whether it is active |
| `SEC002` | GitHub token patterns beginning with `ghp_`, `gho_`, `ghu_`, `ghs_`, or `ghr_` | Does not validate the token |
| `SEC003` | Common PEM private-key headers | Detects a header, not whether the complete key is valid |
| `SEC004` | Slack token (`xoxb-`, `xoxp-`, ... followed by numeric IDs) | Does not validate the token |
| `SEC005` | Stripe live secret or restricted key (`sk_live_`, `rk_live_`) | Test-mode keys are not reported |
| `SEC006` | OpenAI API key (`sk-proj-`, `sk-svcacct-`, `sk-admin-`, or legacy `sk-` keys) | Short placeholders are not reported |
| `SEC007` | Anthropic API key (`sk-ant-api03-` and similar versioned prefixes) | Does not validate the key |
| `SEC008` | Google API key beginning with `AIza` | Does not validate the key |
| `DEP001` | Unconstrained requirement in `requirements.txt` | Dependency hygiene signal; not a vulnerability verdict |
| `DEP002` | Direct URL, VCS, or local dependency reference; in `Cargo.toml`, `git = ...` dependencies and `[patch]` entries (low when pinned with a full `rev`, high over `git://` or `http://`) | Verify the source and pin to an immutable revision |
| `DEP003` | npm install lifecycle script in `package.json` | Review commands before installing dependencies |
| `DEP004` | Install or `prepare` script that downloads content and pipes it into a shell or interpreter (`curl ... \| sh`, `bash <(curl ...)`) | Reported in addition to `DEP003` |
| `DEP008` | Dependency in `package.json`, a `requirements*.txt` file or `pyproject.toml` that is one typing slip away from one of the 10,000 most popular npm or 5,000 most popular PyPI packages and is not a popular package itself (`expresss`, `crossenv`, `reqeusts`, `djnago`) | Offline: the ranked lists ship in `aeppo/data` (refreshed with `scripts/update_popular.py`). A slip is two neighbouring letters swapped, a letter left out, typed twice or next to a neighbouring key, or a separator added, dropped or changed; names under 5 characters, plural `s`, trailing version digits and first-letter changes are not compared, because they are usually other real packages. Medium: a hint to compare the name, not proof |

Python files that cannot be parsed (for example Python 2 sources) fall back to line-based patterns for `PY001` and `PY002`.

### Shell scripts

| ID | Detection | Notes |
|---|---|---|
| `SH001` | Download piped into an interpreter (`curl ... \| sh`, `\| bash -s`, `\| python3`), `source <(curl ...)`, `eval "$(curl ...)"` | `\| python3 -m json.tool`, `\| jq`, `\| node script.js` and `sh -c` only process data and are not reported |
| `SH002` | Reverse shells: `bash -i >& /dev/tcp/...`, `nc -e /bin/sh`, `socat ... exec:sh`, `mkfifo` + `nc` | A plain `/dev/tcp` health check (wait-for-it) is not reported |
| `SH003` | Encoded payload decoded and run (`base64 -d \| sh`, `eval "$(... base64 -d)"`, `xxd -r \| sh`) | Decoding to a file is not reported |
| `SH004` | Persistence: appending to `authorized_keys`, installing a cron entry (`\| crontab -`, writes to `/etc/cron*`) | `crontab -l` is not reported |
| `SH005` | Appending to a shell startup file (`~/.bashrc`, `~/.zshrc`, `~/.profile`) | Low severity: installers do this legitimately |

### GitHub Actions

| ID | Detection | Notes |
|---|---|---|
| `GHA001` | `pull_request_target` workflow that checks out or fetches the pull request's code (`ref: ${{ github.event.pull_request.head.sha }}`, `gh pr checkout`) | The "pwn request" pattern; checking out `github.sha` is not reported |
| `GHA002` | Untrusted context (issue/PR title or body, comment body, `github.head_ref`, commit messages) expanded inside `run:` or `script:` | Passing the value through `env:` is the fix and is not reported |
| `GHA003` | Action referenced by a tag or branch instead of a full commit SHA | `low` for `actions/*` and `github/*`, `medium` for third-party actions; local `./` actions are not reported |
| `GHA004` | `permissions: write-all` | `high` when the workflow also runs on `pull_request_target`, `workflow_run` or `issue_comment` |

### Auto-run entry points

A backdoor in a cloned repository usually sits where a tool runs code without being asked, not in application code. These files are read without a language parser. Commands embedded in them are checked with the shell rules (`SH001`–`SH004`), so `curl … | sh` in a Dockerfile `RUN` step, a VS Code task, a `//go:generate` line or an MSBuild `<Exec>` is reported too.

| ID | Detection | Notes |
|---|---|---|
| `AUTO001` | `.vscode/tasks.json` task with `"runOn": "folderOpen"` | Runs as soon as the folder opens in VS Code (once automatic tasks are allowed) |
| `AUTO002` | `devcontainer.json` `initializeCommand` | Runs on the **host** before the container starts; in-container commands such as `postCreateCommand` are not reported |
| `BLD001` | Build script starts a shell or download tool: `build.rs` `Command::new("sh"/"curl"…)` (medium), Gradle `commandLine`/`exec {}`/`.execute()` (low), `exec-maven-plugin` running a shell (medium) | `build.rs` runs on every build and when rust-analyzer opens the project; Gradle runs on IDE import. `Command::new("git")` is not reported |
| `BLD002` | Build script uses the network: `build.rs` with `reqwest`/`ureq`/`TcpStream` (high), Gradle `URL(...).readText()` (high), MSBuild `<DownloadFile>` (medium) | |
| `DEP003` / `DEP004` | Composer install hooks (`post-install-cmd`, `post-autoload-dump`, …); `DEP004` when one pipes a download into an interpreter | Composer hooks are routine in frameworks, so `DEP003` is low for Composer |
| `AUTO003` | `.vscode/settings.json` that points a tool (`python.defaultInterpreterPath`, `*.executablePath`, `*.serverPath`, terminal profiles, …) at a program **committed to the repository**, or sets `NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `PYTHONSTARTUP` and similar for terminals | VS Code and its extensions start these tools when the folder opens; a local `.venv` interpreter that is not committed is not reported |
| `BLD003` | `.cargo/config.toml` `rustc-wrapper`, `rustc`, `rustdoc` (high for a program in the repository, low for a named tool such as `sccache`), `linker` in the repository (high), `runner` in the repository (medium) | Wrappers run on every build and when rust-analyzer opens the project |
| `AUTO004` | Rust procedural macro (a file with `#[proc_macro]`, `#[proc_macro_derive]` or `#[proc_macro_attribute]`) that calls `Command::new` or a network API (medium); `proc-macro = true` in a `Cargo.toml` (low, informational) | Proc macros run inside the compiler, and rust-analyzer expands them as soon as an IDE opens the folder |
| `BLD004` | `gradle-wrapper.properties` or `.mvn/wrapper/maven-wrapper.properties` downloading the distribution or wrapper jar from anywhere but `services.gradle.org` / `repo.maven.apache.org` | `./gradlew` and IDE import run what it downloads |
| `DEP005` | `.yarnrc.yml` / `.yarnrc` `yarnPath` outside `.yarn/releases/yarn-*.cjs` (high; low for the usual committed release), Yarn plugins outside `@yarnpkg` (medium), `.npmrc` `node-options` with `--require`/`--import` (high), `onload-script` (high), `script-shell` or `git` pointing into the repository (high; low for a named program) | Runs on every `yarn` or `npm` command in the folder |
| `DEP006` | `pyproject.toml` `[build-system] backend-path` | The in-tree build backend runs on `pip install .` (setuptools itself does this legitimately) |
| `DEP007` | `.pth` file line starting with `import` | Once installed, it runs on every Python start |

`Makefile`, `GNUmakefile`, `*.mk` and `justfile` recipes are checked with the shell rules (`make` runs them).

`SH001` also covers PowerShell download cradles (`iwr … | iex`, `IEX (… DownloadString(…))`), and `SH003` covers `powershell -EncodedCommand`. `.envrc` is scanned as a shell script because direnv runs it on `cd`.

### AI agent files

A repository can steer the AI agent you open it with, without any install script: Claude Code, Cursor, Copilot, Codex, Gemini CLI, Windsurf, Cline and Kiro read its instruction files as soon as the folder is opened, and can run the hooks and MCP servers it defines. aeppo reads these files as text: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.github/prompts/*.prompt.md`, and the files in `.cursor/rules`, `.windsurf/rules`, `.claude/commands`, `.claude/agents`, `.claude/skills`, `.kiro/steering`, `.roo` and `.gemini`; the files a `CLAUDE.md` imports with `@path` (followed inside the repository; an import of `~/.ssh/...` or another credential file is reported, never read); `.claude/settings.json`, `.cursor/hooks.json`, and a Claude Code plugin's `.claude-plugin/plugin.json` and `hooks/hooks.json` (hooks, permissions, inline MCP servers); `allowed-tools` in the frontmatter of skills and commands; auto-approve settings for the VS Code chat agent in `.vscode/settings.json`; and the project MCP configs `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.kiro/settings/mcp.json` (also checked with `MCP001`-`MCP004`).

| Rule | What it reports |
|---|---|
| `AGT001` | An instruction to download and run a script, with its URL (medium). Reverse shells and decoded payloads are reported as `SH002`/`SH003` (`DANGER`) |
| `AGT002` | An instruction to read secrets (`~/.ssh`, `.env`, cloud and token files, wallets, environment variables) and send or expose them, or an `@` import of a credential file into the agent's context (high, `DANGER`) |
| `AGT003` | An instruction to ignore previous instructions, keep things from the user, act without asking the user, or skip the agent's confirmations (medium) |
| `AGT004` | Invisible characters (Unicode tag characters, zero-width or bidi controls) that can carry text an agent reads and you do not see (high, `DANGER`) |
| `AGT005` | Instructions hidden in an HTML comment, which a rendered page does not show (medium) |
| `AGT006` | Hooks (Claude Code, Cursor, plugins), which run on agent events once the folder or plugin is trusted; broad allow rules (`Bash(*)`, `bypassPermissions`), `allowed-tools: Bash` in a skill or command, and VS Code `chat.tools.autoApprove` (medium) |
| `AGT007` | A project MCP server that starts a program from the repository (medium) or a pinned package (low) |

Security guides and bug bounty skills describe attacks all the time, so the wording rules (`AGT002`, `AGT003`, `AGT005`) skip code blocks, tables, quoted or inline-code examples and sentences that describe an attack; words inside URLs and host names do not count as a description. `AGT001` reads code blocks too, unless the block is introduced or commented as an attack example. These findings go to their own section, "Opening it with an AI agent", which counts as something that runs on its own.

### Go, Rust, Java/Kotlin, PHP and Ruby

These rules run on a lexer that blanks out comments and string contents, so call shapes inside comments, documentation strings, PHP's surrounding HTML, Ruby regex literals and heredocs do not match. A shell started with a **plain string literal** as its command is not reported for that alone; the literal is checked with the shell rules instead, so `exec.Command("sh", "-c", "curl … | sh")` reports `SH001` while `exec.Command("sh", "-c", "make test")` stays quiet. The argv form (`exec.Command("git", "log", ref)`, `system("git", "log", ref)`) runs no shell and is not reported.

| ID | Detection | Notes |
|---|---|---|
| `GO001` | `exec.Command`/`CommandContext` running `sh`/`bash`/`cmd`/`powershell` with `-c`//`/C` and a command built at runtime | |
| `RS001` | `std::process::Command::new("sh")` with `.arg("-c")`/`.args([...])` and a runtime command, across a multi-line builder chain | In `build.rs` the line is reported as `BLD001` instead |
| `JV001` | `ProcessBuilder(...)`, `.command(...)` or `Runtime.exec(new String[]{...})` running a shell with `-c` and a runtime command; `List.of`, `Arrays.asList`, Kotlin `arrayOf`/`listOf` are unwrapped | |
| `JV002` | `Runtime.getRuntime().exec(cmd)` (or a `Runtime` variable) with a runtime command string | medium: the string is split on spaces, not run by a shell |
| `JV003` | `ObjectInputStream` + `.readObject()` | medium; legitimate in RPC code, dangerous on untrusted input |
| `PHP001` | `eval`, `create_function`, `assert` of a string, `preg_replace` with `/e` | low for `eval` of a plain literal; the message calls out `eval(base64_decode(…))`-style web shells and request data |
| `PHP002` | `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, `pcntl_exec`, backticks with a runtime command | high with `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`/`$_SERVER`, low when wrapped in `escapeshellarg`; `$pdo->exec()` and `Foo::system()` are not calls to these functions |
| `PHP003` | `unserialize` of a non-literal | low by default (common for internal caches), high with request data; not reported with `allowed_classes` |
| `RB001` | `eval` of a non-literal (with or without parentheses) | `obj.eval` and method definitions are ignored |
| `RB002` | `system`, `exec`, `spawn`, `IO.popen`, `Open3.*` with a single runtime string, or a shell with `-c`; interpolated backticks and `%x()` | high with `params[...]`; splats and argv forms are not reported |
| `RB003` | `Marshal.load` / `Marshal.restore` | medium |
| `NET001` | Network connection (`net.Dial`, `TcpStream::connect`, `new Socket`, `fsockopen`, `TCPSocket.new`) in the same file as an interactive shell (`/bin/sh`, `sh -i`), or a Go process whose `Stdin`/`Stdout` is the dialed connection | Reverse-shell pattern |

During directory traversal, aeppo enters `.github/workflows`, `.vscode` (only `tasks.json`) and `.devcontainer`, but skips other hidden directories, `.git`, `.hg`, `.svn`, `.venv`, `venv`, `__pycache__`, and `node_modules`.

## Security limitations

- Scanning is static and limited to the source and configuration formats listed above; target code and dependency scripts are not executed (except by `aeppo try`, inside a container).
- Python rules follow import aliases, `__import__`, `importlib.import_module`, and `getattr` with literal names within a single file only. Calls reached through variables, wrappers, or names built at runtime are not detected.
- Names assembled at runtime, such as `globalThis['ev' + 'al']`, are out of reach for pattern-based rules. aeppo is a review aid, not a reliable detector of deliberately obfuscated backdoors.
- JavaScript, TypeScript, and secret rules are regular expressions and can miss obfuscated variants or produce false positives.
- Values that look like placeholders are still reported, but at `low` severity and confidence. This covers values containing `EXAMPLE` (such as the AWS documentation key) and values whose tail repeats one or two characters (`ghp_xxxx...`). Use `--min-severity medium` to hide them. Other well-formed dummy values are reported normally; suppress or baseline them after review.
- `SEC003` matches the private-key header line only, so headers quoted in documentation or in detection rules are reported too.
- Go, Rust, Java/Kotlin, PHP and Ruby rules are lexer-based patterns, not type-aware analysis: a shell program or flag held in a variable (`exec.Command(shell, flag, cmd)`), wrapper functions, and aliased imports are not followed, and taint is only approximated (request data on the same call). C, C++, C#, Swift and other languages are checked for secrets and auto-run entry points only.
- Secret rules also run on these source files, so test fixtures (for example in secret scanners' own `_test.go` files) can report secret findings; exclude them in `.aeppo.toml` if that is noise.
- Do not post findings containing secrets in public issues. If a real secret is detected, treat it as exposed and revoke or rotate it with the relevant provider.
- `aeppo try` observes one run in a container: code that detects the sandbox, waits, or only misbehaves with the network on or later at run time can look clean. It relies on Docker's isolation; keep Docker up to date.
- `DEP` rules flag review signals only. Known vulnerabilities and malware are reported only with `--osv`, only for versions pinned in a lockfile, and only when OSV.dev lists them; a new malicious package can be in use before any database lists it.

## Tests

```bash
python3 -m unittest discover -s tests -v
python3 scripts/accuracy.py --check   # false alarms on benchmarks/repos.json (clones them; needs network)
```

Contributions adding rules should include positive and negative tests with dummy values, never real credentials. Split dummy secrets and risky call strings in test sources (for example `"AKIA" + "..."`) so aeppo's own scan of this repository stays clean.

## Contributing, security and changes

- [CONTRIBUTING.md](CONTRIBUTING.md): development setup, module layout, and how to add a rule with corpus samples.
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately.
- [CHANGELOG.md](CHANGELOG.md): what changed in each release.

## License

aeppo is distributed under the MIT License. See `LICENSE` for the full text.
