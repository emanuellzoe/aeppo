# Design: `aeppo inventory`

Status: npm, pnpm, pipx, cargo, Homebrew, editor extensions, MCP servers, startup items (launchd, systemd, autostart), shell startup files, global git config, credentials on disk and `--projects` are implemented. See the README for usage.

## Why

`aeppo check` vets a repository before you try it. Most of the risk on a developer's laptop is
already installed: global command-line tools and editor extensions run every day with the user's
full access. `aeppo inventory` lists what is installed and looks each exact version up in OSV.dev,
the same way `--osv` checks lockfiles.

## What it reads

Metadata files only. aeppo never runs an installed tool (`npm ls`, `pip list`, `brew list`,
`code --list-extensions`), because running a tool is exactly what a compromised one wants.

| Source | Files read | OSV ecosystem |
|---|---|---|
| npm and pnpm global packages | `package.json` of each package in the global `node_modules` | npm |
| pipx | `*.dist-info/METADATA` in each pipx venv | PyPI |
| cargo | `~/.cargo/.crates2.json` | crates.io |
| Homebrew formulae and casks | `INSTALL_RECEIPT.json` in `Cellar/<formula>/<version>/` and `Caskroom/<cask>/.metadata/` | none (listed; the tap is checked) |
| VS Code, Cursor, VSCodium extensions | `package.json` of each folder in `~/.vscode/extensions` and equivalents | none (see below) |
| MCP servers of AI agents (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Gemini CLI, Kiro, Codex) | Their MCP config files (JSON, JSON with comments, or Codex's TOML), read by `aeppo.mcp`; values of `env` and headers are never reported | npm or PyPI, for versions pinned after a package runner |
| Startup items, shell startup files, global git config | launchd plists, systemd user units, autostart `.desktop` files, `~/.zshrc` and the like, `~/.gitconfig` and its `core.hooksPath` hooks, read by `aeppo.persistence` as text | none (checked for persistence patterns, `PER001`-`PER005`) |
| Running processes (macOS and Linux) | The process table: `/proc` on Linux, `/bin/ps` on macOS (run without a shell); read only when machine-wide places are included (as for Homebrew). Only Node.js, Bun and Deno processes that run inline code (`-e`, `--eval`, `-p`, `deno eval`) with no terminal are kept; the code itself is never shown or stored | none (`PROC001`) |
| Credentials on disk | `~/.ssh` private keys (OpenSSH header: cipher `none` means no passphrase), NEAR and Solana key files, CLI token files (npm, PyPI, AWS, git, netrc, gh, cargo, gem, kube, Docker, Vercel, gcloud, Terraform), shell startup files, project `.env` files; read by `aeppo.credentials`, which returns places, kinds and counts, never values | none (`CRED001`-`CRED004`) |
| Projects in a folder (`--projects DIR`) | Lockfiles, with the existing `aeppo.lockfiles` parsers, and project MCP configs | per lockfile |

Locations are found from well-known paths and environment variables (`NPM_CONFIG_PREFIX`,
`PIPX_HOME`, `CARGO_HOME`, `HOMEBREW_PREFIX`), not by asking the tools.

## Checks

- `VULN001` and `MAL001` for every package version OSV.dev knows, with the upgrade that fixes them.
- `NPM001` when npm's own entry files (`lib/cli.js`, `bin/npm-cli.js`, `bin/npx-cli.js`) were changed: too large, packed, padded or carrying a campaign marker. These three files are read as text; nothing in npm is run.
- Extensions (implemented: the marketplace malicious list and `.vsix` installs; planned: the rest): publisher, version and install date, and a flag for extensions that declare
  `activationEvents: ["*"]` or `onStartupFinished` (they run in every window) and for extensions
  installed from a `.vsix` file rather than a marketplace.
- Folders that look like a package but have no readable metadata are listed, not skipped.

## Output

Text, JSON and HTML, like `aeppo check`, with a verdict per source (🔴 danger, 🟡 review,
🟢 no known issues) and the upgrade command to run. Exit codes follow `check`: 3 danger, 1 review,
0 clear, 2 error.

## Network

Only package names, ecosystems and versions are sent to OSV.dev, in batches. `--offline` lists the
inventory without any lookup. Nothing else about the machine (paths, user name, extension list) is
sent anywhere.

## Order of work

1. npm and pnpm global packages, pipx, and VS Code/Cursor extensions: the most common attack paths.
2. cargo and Homebrew.
3. `--projects DIR` for the repositories in a folder.
