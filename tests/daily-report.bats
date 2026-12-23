#!/usr/bin/env bats
# daily-report tells the operator why it failed, and that the agent's sign-in is about to end.

setup() {
  [[ $(uname) == Linux ]] || skip "needs GNU date and mv"
  REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"; export HOME="$BATS_TEST_TMPDIR/home"
  LIB="$BATS_TEST_TMPDIR/lib"; mkdir -p "$HOME" "$LIB/harness"
  echo "write the report {{FULL_REPORT}}" > "$LIB/daily-report.prompt"
  sed -e "s#LIB=/usr/local/lib/agent-ops#LIB=$LIB#" -e "s#^OPS_CONF=[^;]*#OPS_CONF=/nonexistent#" \
    "$REPO/bin/daily-report" > "$BATS_TEST_TMPDIR/daily-report"
}

agent() { printf '#!/bin/bash\ncat >/dev/null\n%s\n' "$1" > "$LIB/harness/run-headless"; chmod +x "$LIB/harness/run-headless"; }
report() { run bash "$BATS_TEST_TMPDIR/daily-report"; [ "$status" -eq 0 ]; sent="$(cat "$HOME/work/daily/latest-summary.txt")"; }

@test "a failure printed on stdout reaches the operator" {
  agent 'echo "Failed to authenticate: this login reached its time limit"; exit 1'
  report
  [[ "$sent" == *"daily report failed"*"user $(id -un), exit code 1"* ]]
  [[ "$sent" == *"this login reached its time limit"* ]]
}

@test "a failure printed on stderr still reaches the operator, and a silent one says so" {
  agent 'echo "network down" >&2; exit 3'
  report
  [[ "$sent" == *"exit code 3"*"network down"* ]]
  agent 'exit 4'
  report
  [[ "$sent" == *"exit code 4"*"the agent printed nothing"* ]]
}

@test "a sign-in about to end is added to a good summary, other warnings are not" {
  agent 'echo "All quiet."; echo "Warning: this sign-in ends between A and B." >&2; echo "Warning: MCP servers blocked" >&2'
  report
  [[ "$sent" == "All quiet."*"this sign-in ends between A and B. (user $(id -un) on this server)"* ]]
  [[ "$sent" != *"MCP"* ]]
}

@test "a good summary without warnings is sent as it is" {
  agent 'echo "All quiet."'
  report
  [ "$sent" = "All quiet." ]
}
