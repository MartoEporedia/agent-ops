# Security model

## Threats considered
- **Prompt injection** through anything the agent reads: logs, web pages, scan results,
  WordPress metadata, the proposals file. The agent treats them as data (instructions say so),
  but the design assumes it may still be fooled. So what it *can* do is bounded by `ops`.
- **A compromised site or container user** on the same host trying to make the agent (or the
  root-owned tools) read or write files for them: symlinked logs, symlinked env files, crafted
  metadata. Logs are opened once and the descriptor is checked to be the path itself; env files
  are written atomically through an exclusive temp file in a root-only directory; metadata is
  reduced to version-shaped strings.
- **The agent editing its own rules or instructions.** Harness policies and instructions live
  in root-owned system locations; the agent's home holds only `~/work`.
- **The workstation agent escaping its worktree**, e.g. by rewriting `.git` to run code through
  git config. The inbox script derives the gitdir from the main repository, disables hooks and
  fsmonitor, rewrites `.git`, rejects changes under `.git`, CI or agent settings, and opens the
  pull request itself. The agent has file tools only and gets the proposal inside its prompt.

## What the agent can do
Exactly the `ops` subcommands (`ops --help`). With `OPS_AGENT_PROFILE=ask`, `change` commands
run when the harness approval is granted by a human. With `read-only`, they never run as the
agent user.

## What is out of scope
- A malicious operator, or a compromised harness binary.
- Secrets readable by the agent user outside `ops` (do not put any in its home).
- Codex's workstation inbox can read files outside the worktree (its sandbox confines writes and
  network, not reads). Run the inbox as a dedicated user if that matters to you, or use the
  Claude Code adapter.

## Reporting
Open a private security advisory on the GitHub repository.
