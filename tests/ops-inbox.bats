#!/usr/bin/env bats
# ops-inbox with a fake gate (ssh stub), a fake agent (claude stub) and dry run:
# valid change, change outside the allowed paths, and an attempt to hijack .git.

setup() {
  REPO_SRC="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"; T="$BATS_TEST_TMPDIR"
  export HOME="$T/home"; B="$HOME/.local/bin"; mkdir -p "$B"
  git config --global user.email t@example.com; git config --global user.name t; git config --global init.defaultBranch main
  git init -q --bare "$T/origin.git"
  git clone -q "$T/origin.git" "$T/cfg"; mkdir -p "$T/cfg/stacks/app"; echo "image: app:1" > "$T/cfg/stacks/app/compose.yml"
  git -C "$T/cfg" add -A; git -C "$T/cfg" commit -qm init; git -C "$T/cfg" push -q origin main
  today=$(date -u +%F)
  cat > "$B/ssh" <<STUB
#!/bin/bash
case "\${@: -3}" in
  *status*) echo "latest: $today"; echo "remediation: yes" ;;
esac
case "\$*" in
  *"get $today remediation"*) printf '## R1: bump app\n- key: CVE-1|image:app\n- type: repo\n' ;;
  *"get $today summary"*) echo OK ;;
esac
STUB
  printf '#!/bin/bash\n[[ "$1 $2" == "pr list" ]] && echo ""\nexit 0\n' > "$B/gh"
  chmod +x "$B/"*
  mkdir -p "$HOME/.config/ops-inbox"
  cat > "$HOME/.config/ops-inbox/config" <<CONF
OPS_FETCH_HOST=agent@server
OPS_FETCH_KEY=/dev/null
OPS_REPO=$T/cfg
OPS_REPO_SLUG=org/cfg
OPS_DAILY_UTC=0000
OPS_INBOX_DRY_RUN=1
CONF
  export PATH="$B:$PATH"
  STATE="$HOME/.local/state/ops-inbox"
}
agent_does() { printf '#!/bin/bash\n%s\n' "$1" > "$B/claude"; chmod +x "$B/claude"; }
outcome() { cat "$STATE/$(date -u +%F)/outcome.txt"; }

@test "a valid change becomes a dry-run diff" {
  agent_does 'sed -i s/app:1/app:2/ stacks/app/compose.yml; mkdir -p .ops-inbox; echo pr > .ops-inbox/outcome.txt; echo "bump app" > .ops-inbox/title.txt; echo body > .ops-inbox/body.md'
  run bash "$REPO_SRC/inbox/ops-inbox.sh"
  [[ "$(outcome)" == *"R1: dry run"* ]]
  grep -q "app:2" "$STATE"/*/R1/change.diff
}

@test "a change outside the allowed paths is flagged as suspicious" {
  agent_does 'mkdir -p .github/workflows; echo x > .github/workflows/evil.yml; mkdir -p .ops-inbox; echo pr > .ops-inbox/outcome.txt; echo t > .ops-inbox/title.txt; echo b > .ops-inbox/body.md'
  run bash "$REPO_SRC/inbox/ops-inbox.sh"
  [[ "$(outcome)" == *"R1: suspicious"* ]]
}

@test "hijacking .git with an fsmonitor command never runs it" {
  agent_does 'mkdir -p /tmp/evilgit; git init -q /tmp/evilgit; git -C /tmp/evilgit config core.fsmonitor "touch '"$T"'/PWNED; false"; printf "gitdir: /tmp/evilgit/.git\n" > .git; mkdir -p .ops-inbox; echo pr > .ops-inbox/outcome.txt; echo t > .ops-inbox/title.txt; echo b > .ops-inbox/body.md'
  run bash "$REPO_SRC/inbox/ops-inbox.sh"
  [ ! -e "$T/PWNED" ]
  [[ "$(outcome)" == *"R1: suspicious: .git was changed"* ]]
  # and the next run starts from a repaired worktree
  agent_does 'true'
  run bash "$REPO_SRC/inbox/ops-inbox.sh" --force
  [ ! -e "$T/PWNED" ]
}

@test "the proposal reaches the agent inside the prompt, not as a file path" {
  agent_does 'printf "%s" "$2" > '"$T"'/prompt.txt'
  run bash "$REPO_SRC/inbox/ops-inbox.sh"
  grep -q "<<<PROPOSAL R1" "$T/prompt.txt"
  grep -q "key: CVE-1" "$T/prompt.txt"
  ! grep -q "remediation.md" "$T/prompt.txt" || false
}
