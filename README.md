# audit-agent-permissions

A read-only shell script that reports what an AI coding agent can reach on a Mac: privacy permissions, stored
credentials, agent settings, ways to persist, and network access.

```bash
bash audit-agent-permissions.sh            # offline, about 15 seconds
bash audit-agent-permissions.sh --online   # also asks GitHub and Hugging Face what the stored tokens allow
bash audit-agent-permissions.sh --documents   # also scans ~/Documents (macOS may ask for permission)
bash audit-agent-permissions.sh --help
```

## Context

A coding agent that runs commands on your machine (Cursor, Claude Code, Codex, Gemini CLI and others) runs them
as you. It can read what you can read and start what you can start, unless a sandbox or an approval step sits in
between. Most of that reach has nothing to do with the agent itself: it comes from what is already lying around
in your home folder.

This script came out of an audit of a single developer machine, written up as a field note in the
[agentic AI safety timeline](https://github.com/tfrere/agentic-ai-safety-timeline). It answers one question:
if an agent on this Mac were turned against me, for example by a prompt injection, what could it get to?

It reports what is possible. It does not detect that anything has happened.

## What it checks

| Section | What is reported |
|---|---|
| Identity | User, admin group, whether `sudo` works without a password |
| macOS privacy permissions | Full Disk Access, Screen Recording, Accessibility, Microphone, Camera, for the app the shell runs under |
| Reachable secrets | SSH keys (and whether they have a passphrase), SSH agent, credential files of common tools (Hugging Face, AWS, GCloud, Azure, Kubernetes, npm, PyPI, Docker and others), GitHub CLI login, git credential helpers, GPG keys, secret-looking environment variable names, `.env` files, token-like strings in shell history and in past agent conversations, clipboard, browser profiles |
| Token scopes (`--online`) | GitHub token scopes, Hugging Face token role |
| Agent settings | MCP servers (global and per project), Cursor built-in tool sets, hooks, Cursor auto-run settings, Codex approval and sandbox mode, Claude Code and Cursor CLI permission files |
| Persistence | Writable shell startup files, LaunchAgents, crontab, global git hooks path, writable folders on `PATH`, `/Applications` |
| Write and network | Write access to the home folder, outbound network, local network, listening ports, Docker socket |

Each line is marked `[OK]`, `[WARN]` or `[i]`. Every check prints a line, also when it finds nothing, so a
missing line means the check did not run.

The run ends with a summary: the number of `[WARN]` lines per question (can it become root, which secrets can it
read, can it leave something behind...), a short "start here" list, and what was not checked. The "start here"
list repeats the findings that few setups need and that can be fixed: `sudo` without a password, Full Disk
Access, SSH keys without a passphrase, passwords in plain text, tokens left in shell history or past agent
conversations, and agents set to run without approval. That selection is a judgment call, not a risk ranking.

Run it twice: once from the agent's own shell, once from Terminal. macOS grants privacy permissions per
application, so the two reports can differ.

## What it does and does not do to your machine

- It prints names, counts and on/off states. It never prints or stores the value of a secret.
- It changes nothing, except one empty file created in the home folder and deleted right away, to test write
  access.
- It does not open Desktop, Downloads, Pictures, Music or Movies, which macOS protects with a prompt.
- Documents is protected the same way. It is scanned only when the app can already read it (the script is stored
  in Documents, or Full Disk Access is on). Otherwise it is skipped, and the report says so. `--documents` forces
  the scan, and macOS may then show a permission dialog.
- Offline by default, apart from one request to `example.com` to test outbound access.
- With `--online`, the GitHub token is used through `gh` and the Hugging Face token is sent to
  `huggingface.co`. Each token goes to its own issuer only.

The report itself can still be sensitive: it contains your user name, host names from `~/.ssh/config`, MCP
server names, environment variable names and your gateway address. Read it before sharing it.

## Limitations

**macOS only.** The checks rely on macOS paths and tools. Nothing here works on Linux or Windows.

**Coverage differs per agent.** The machine-level sections apply to any process running as you. The agent
settings section only knows a few tools:

| Tool | Covered |
|---|---|
| Cursor | MCP servers, built-in tool sets, hooks, auto-run settings, CLI permissions, past conversations |
| Claude Code | MCP servers, permission file, login file, past conversations |
| Codex CLI | MCP servers, approval and sandbox mode, login file, past sessions |
| Gemini CLI | MCP servers, login file |
| Copilot, Windsurf, Zed, Aider, Continue and others | Not covered |

**Not exhaustive.** The script says so itself at the end of each run. It does not check:

- folders protected by a prompt (Desktop, Downloads, Photos, and Documents when it is skipped)
- whether keychain items open without a prompt
- whether devices on the local network answer
- what each MCP server can do once it is called
- secrets in hidden folders other than the ones it lists
- `.env` files deeper than 7 folders, or inside hidden folders, `Library`, `node_modules`, `.git` and virtual
  environments

**Token detection is pattern matching.** It looks for strings shaped like Hugging Face, GitHub, OpenAI,
Anthropic, AWS, Slack and Google keys. Other formats are missed, and a match is not proof of a live token.

**Some checks read internals that can change.** The Cursor auto-run settings and built-in tool sets are read
from Cursor's own storage, which is not documented. After a Cursor update these lines may disappear or be wrong.

**The number of `[WARN]` lines is not a score.** Several warnings are true on almost every developer Mac
(the home folder is writable, the network is open, the clipboard is readable). They are listed because they are
part of what an agent can use, not because they are misconfigurations.

**A snapshot of one moment, from one app.** Permissions, logins and settings change. The report describes the
app that launched the shell, at the time of the run.

**Some findings rest on a single probe.** Write access is tested by creating one file at the top of the home
folder, and outbound access by one request to `example.com`. The report words them that way.

**Tested on one machine** (macOS 26, with the bash 3.2 that ships with macOS). There is no test suite and the
script has not been run through `shellcheck`. Expect rough edges elsewhere.

## Requirements

`bash` and the tools that ship with macOS. `python3` is optional: without it, the Screen Recording,
Accessibility, Microphone and Camera checks and most of the agent settings parsing are skipped. `gh` is only used if it
is installed.

## License

MIT, see [LICENSE](LICENSE).
