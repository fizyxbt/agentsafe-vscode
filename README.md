# agentsafe-vscode

`agentsafe-vscode` is a dependency-free VS Code and Cursor extension for local AI coding-agent repository preflight checks. It scans the current workspace for public-repo hygiene, `AGENTS.md`-style instruction risks and MCP configuration risks.

It is for developers preparing repositories for Codex, Claude Code, Gemini CLI, Cursor, VS Code, GitHub Copilot coding agent or MCP-based workflows before they commit or open a pull request.

## Install

For local development, open this folder in VS Code or Cursor and run the extension host. The extension contributes one command:

```text
Agentsafe: Scan Workspace
```

## What it checks

- Required public files, strict `.gitignore` entries and README safety sections.
- Forbidden artifacts such as `.env`, `node_modules`, `dist`, `build`, `coverage`, logs and caches.
- Agent instruction files such as `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules` and `.mdc` files.
- MCP config files in JSON, including shell wrappers, downloader commands, unpinned package runners and committed secret-shaped env values.

## Privacy

`agentsafe-vscode` runs locally inside the editor. It reads only files under the open workspace folders and does not collect user data, prompts, pull request comments, issue text or unrelated filesystem content.

## Security

The extension audits text and config metadata only. It does not execute commands from instruction files or MCP configs. Do not put secrets, customer data, private screenshots or private repository content in config files, GitHub issues, prompts or logs.

## No telemetry

`agentsafe-vscode` has no telemetry, analytics, tracking, crash reporting or usage reporting.

## Local-only behavior

The extension makes no network requests and sends no repository content anywhere. It uses Node.js standard-library modules and the VS Code extension API only.

## What files are generated

No files are generated. The extension shows findings in an output channel and status message. It does not write reports, logs, `.env` files, build folders, dependency folders or analytics files.

## Safe usage before running in a real repo

Run the scan in a test workspace first. Review any printed file paths before sharing output. If a real secret is found, rotate it immediately instead of only deleting it from the latest commit.

## Development

```sh
npm test
```

