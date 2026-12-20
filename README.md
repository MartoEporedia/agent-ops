# agent-ops

Let an AI coding agent — **Claude Code, Codex CLI or opencode** — look after a Linux server
with Docker: check its health, spot attacks and vulnerabilities, and propose fixes as pull
requests, **without giving it root**.

```
                  server                                         your workstation
 ┌───────────────────────────────────────────────┐         ┌──────────────────────────┐
 │ ops-watch (every 15 min, no LLM) ──► notify   │         │ ops-inbox (every 15 min) │
 │ ops-scan  (nightly trivy + CISA KEV)          │  ssh,   │  fetch report ──► agent  │
 │ daily report: agent, read-only ──► ~/work ────┼─────────┼► with file tools only    │
 │        │                                      │ forced  │  ──► script opens the PR │
 │        └── sudo ops <fixed command> ── root   │ command │      (you review/merge)  │
 └───────────────────────────────────────────────┘         └──────────────────────────┘
```

## Integration SDK

The [Node.js SDK and outbound client](sdk/README.md) validate and reduce existing
reports locally. Consumers can use the library offline or send a report to a
compatible receiver. No hosted account is needed to run the local tools.

## Customer reporting

[Agent Ops Brief](brief/README.md) is an offline reporting tool for managed service
providers. Run `make brief` with Node.js 22+ and open `build/agent-ops-brief.html`.
It combines one host's scan history with an operator-provided HTTPS header snapshot.
The downloadable customer report needs no JavaScript.

## How it stays safe

The perimeter is **not** the agent harness. It is:

1. an **unprivileged user** whose only sudo rule is `/usr/local/sbin/ops`;
2. **`ops`**: a wrapper with fixed subcommands and validated arguments. Every subcommand is
   `read` (allowed) or `change` (needs a human). Logs are redacted (IPs, e-mails, tokens) and
   read only through descriptors verified not to be symlinks. Env values are never printed.
   Every change is logged;
3. a **read-only profile** (`OPS_AGENT_PROFILE=read-only`): `ops` itself refuses `change`
   commands for the agent user, for harnesses that cannot guarantee "ask";
4. a **forced-command gate** for the workstation key: it can only download the report files and
   the `ops export` document.

The harness configuration is generated from the same command registry (`ops --policy`) and adds
defense in depth: no bypass modes, no MCP servers, instructions in root-only locations.

| | Claude Code | Codex CLI | opencode |
|---|---|---|---|
| system policy users cannot override | `/etc/claude-code/managed-settings.json` | `/etc/codex/requirements.toml` | `/etc/opencode/opencode.json` (system config) |
| `read` commands | allow | `allow` rule | allow |
| `change` commands | ask | `prompt-user` (forbidden in headless) | ask — **not verified headless** |
| OS sandbox | no | yes (Linux: Landlock/seccomp) | no |
| instructions | `/etc/claude-code/CLAUDE.md` | `additional_developer_instructions` | `/etc/opencode/AGENTS.md` |
| recommended profile | `ask` | `ask` | **`read-only`** |
| workstation inbox | `--restricted`, file tools only | sandbox `workspace-write`, network off; **reads outside the worktree are not confined** | bash/webfetch denied, no external directories |

Codex notes, from a run on Ubuntu 24.04 (codex 0.172):
- managed `requirements.toml` accepts only restrictive rules, so `read` commands are allowed by a
  root-owned system rules file (`/etc/codex/rules/agent-ops.rules`) and `requirements.toml`
  holds `prompt-user`/`forbidden` for changes; Codex keeps the most restrictive result, so a rule
  the agent adds to its own profile cannot remove the approval;
- Ubuntu ≥ 23.10 blocks the user namespaces bubblewrap needs (`apparmor_restrict_unprivileged_userns`),
  so the sandbox does not start. The installer adds an AppArmor profile that lets `/usr/bin/bwrap`
  create them (`OPS_CODEX_APPARMOR=no` to skip): this re-opens user namespaces through bwrap for
  every local user, which is the trade-off of running the Codex sandbox there;
- inside the sandbox `sudo` cannot work (`no_new_privs`): `sudo ops` runs only for commands an
  `allow` rule fully matches, which Codex runs outside the sandbox. Not yet verified with a model run.

## What you get

- `ops status|ps|inspect|logs|tail|stats` — containers, never their env
- `ops auth|bans|ports|users|integrity|certs|upgradable` — SSH logins, fail2ban, listening
  sockets, sudoers and key fingerprints, system file integrity
- `ops cve [CRITICAL|HIGH] [all]` — last nightly scan with CISA KEV and accepted risks;
  `ops scan-errors`, `ops inventory`, `ops upstream <image>` (newest registry tags)
- `ops export` — the last scan (findings with KEV, upgrades, coverage), the inventory (kernel,
  OS, docker, listening ports, registry images), the running containers with their image digests
  and the log incidents (without client pseudonyms) as **one JSON document**, for a control panel
  such as Mission Control; the fetch gate serves it as `export`
- `ops html` — the last scan as **one self-contained HTML page**: what to fix first (KEV,
  critical with a fix), findings per host/container/registry image, what is new and what was
  fixed since the previous scan, **which upgrade closes the most** and what is still waiting
  for a fix (one finding per vulnerability and source package: ffmpeg's seven libraries are
  one; build-only packages such as kernel headers and compilers are listed, not counted),
  coverage, and the **history**: critical, high and KEV over
  time, new vs resolved per scan, a sparkline per target (SVG drawn by `ops`, from the
  `history.jsonl` that `ops-scan` appends to through `ops scan-summary`). No scripts, no external resources, a CSP that
  forbids both; WCAG AA in light and dark mode. `ops-scan` writes it as `report.html` next to
  the other reports (`ssh host sudo ops html > report.html` to look at it)
- `ops remediation <package-or-target>` (Go) exports fix candidates and scan coverage as
  JSON. Pass a package such as `pillow` or the exact target shown in the HTML report,
  such as `n8n-baileys`. Use the reported versions and advisories to locate the owning
  manifest or upstream image. Verify coverage, test the proposed update, and scan the
  rebuilt artifact before treating the finding as resolved.
- registry scanning: the newest tagged images of **Amazon ECR, GitHub Container Registry and
  OCI Container Registry**, pulled by digest without a docker daemon, one SBOM per digest
  rescanned every night; runs without a host too (ECS Fargate, OCI container instances);
  optionally each SBOM goes to **Dependency-Track**
  ([docs/registries.md](docs/registries.md))
- `ops env-check|env-keys|env-diff|env-set|env-unset` — env files kept in **OCI Vault, AWS
  Secrets Manager / Parameter Store, Google Secret Manager or Azure Key Vault**
  ([docs/secrets.md](docs/secrets.md))
- `ops restart|stack-up|unit-restart|nginx-reload|security-upgrade` — changes, with approval
- optional modules: `nginx-logs` (`web`, `nginx-errors`), `http-routes`, `wordpress`, `cloudpanel`,
  and **`logscan`**: an hourly deterministic log analysis (no LLM) that hands the agent only
  aggregated results with **pseudonymized clients** (HMAC with a root-only monthly key):
  security incidents (`ops incidents`: sensitive paths answered 200, brute force, floods, 5xx
  spikes, traversal/SQLi/XSS/RCE patterns, SSH logins), the most used real routes normalized for
  e2e and smoke tests (`ops paths`), scanner noise apart (`ops scanners`). `ops ban <pseudonym>`
  is resolved by root: the agent never sees the real address
- **configurable autonomy**: `OPS_AUTO_ACTIONS="restart=3/1h ban=20/1h"` lets the agent run those
  change commands without approval; `ops` enforces the rate limit, audits and always notifies.
  Default: none, every change needs a human
- a **daily report** with numbered fix proposals (R1, R2… with cause, steps, check, rollback),
  turned into pull requests on your configuration repository by the workstation inbox

## Implementation

The four tools that run as root are **Go binaries** without dependencies: `ops`, `ops-logscan`,
`ops-watch`, `ops-secrets`. They run no shell, and they parse `ops.conf` as data instead of
executing it. The scripts that orchestrate or that you may want to read and adapt stay in bash:
`ops-scan` (trivy), `daily-report`, `ops-notify`, the fetch gate, the workstation inbox and the
installer. The original shell/Python versions of the four tools are still in `bin/` and pass the
same test suites. They are a fallback (`OPS_IMPL=shell`) and will be removed in a future release.

Releases ([GitHub releases](https://github.com/MartoEporedia/agent-ops/releases)) ship static
binaries for linux amd64/arm64, `SHA256SUMS` and a **build provenance attestation**. The installer
checks both: the attestation offline with the bundle attached to the release, so servers need no
GitHub login.

## Install

On the server (Ubuntu 24.04 tested; needs docker, trivy, jq, python3 for the daily report; gh is
optional and enables the provenance check):

```sh
git clone https://github.com/MartoEporedia/agent-ops && cd agent-ops && git checkout v0.1.3
sudo ./install.sh check
mkdir -p ~/server-config && cp etc/ops.conf.example ~/server-config/ops.conf   # edit it; keep it in a private repo
echo 'OPS_RELEASE=v0.1.3' >> ~/server-config/ops.conf       # Go binaries from that release
sudo ./install.sh files ~/server-config
sudo ./install.sh notify        # Telegram (pairing code) or webhook
sudo ./install.sh enable
```

Then log in as the agent user and start your harness there (`claude`, `codex` or `opencode`),
signed in with your own account. To update, check out the new tag, set `OPS_RELEASE` to it, and
run `install.sh files` again: every run backs up what it replaces in `/root/agent-ops-bak-<date>`.

On your workstation, for fix pull requests:

```sh
ssh-keygen -t ed25519 -N '' -f ~/.ssh/ops_fetch
scp ~/.ssh/ops_fetch.pub server: && ssh server sudo ./agent-ops/install.sh fetch-key ops_fetch.pub
./install.sh inbox              # creates ~/.config/ops-inbox/config the first time: edit it, run again
```

For Mission Control, give it a key of its own, installed the same way (it reaches only the gate):

```sh
ssh-keygen -t ed25519 -N '' -f mission-control/.local/keys/agent_ops
scp mission-control/.local/keys/agent_ops.pub server: && ssh server sudo ./agent-ops/install.sh fetch-key agent_ops.pub
ssh -i mission-control/.local/keys/agent_ops ops-agent@server export | head -c 300   # one JSON document
```

## Status

In production on one host since 29 November 2026 (Ubuntu 24.04, ARM64, CloudPanel with WordPress
and a dozen Docker stacks, Claude Code as the harness, OCI Vault for the env files). What has been
tested, and how:

| | how |
|---|---|
| `ops` (Go) | the bats suites run unchanged on the binary; on a VM, 23 read commands with output identical to the shell version; on the production host, output identical before/after the switch |
| `ops-logscan`, `ops-secrets` (Go) | the pytest suites run unchanged on the binaries; logscan outputs identical to the Python version on real logs |
| `ops-watch` (Go) | Go tests; same alerts and baseline as the Python version on a VM, except two deliberate changes (hidden files included, symlinks recorded by target) |
| secret backends | all against fake CLIs; `aws_sm` and `aws_ssm` against a real AWS account; `oci` in production (read, boot sync); `gcp`, `azure` not on real accounts yet |
| installer | end to end in a clean container and on a VM; release download and checksum check in production |
| Claude Code | in production (headless daily report, interactive sessions) |
| Codex CLI | rules checked with `codex execpolicy`; sandbox on Ubuntu 24.04 (needs the AppArmor profile); not yet run with a model |
| opencode | configuration generated; not yet run with a model, so use the `read-only` profile |

## License

Apache-2.0
