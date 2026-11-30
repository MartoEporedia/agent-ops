#!/usr/bin/env bats
# run-headless finds the harness where per-user installers put it, with systemd's minimal PATH.

setup() {
  REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"; export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME/.local/bin" "$HOME/work"
  printf '#!/bin/sh\necho "claude ran: $*"\n' > "$HOME/.local/bin/claude"; chmod +x "$HOME/.local/bin/claude"
}

@test "claude in ~/.local/bin is found with a minimal PATH" {
  run env -i HOME="$HOME" PATH=/usr/bin:/bin bash -c "echo hello | '$REPO/harness/run-headless' claude-code '$HOME/work'"
  [ "$status" -eq 0 ]
  [[ "$output" == *"claude ran: -p hello --permission-mode dontAsk"* ]]
}

@test "an unknown harness is refused" {
  run bash -c "echo x | '$REPO/harness/run-headless' nope '$HOME/work'"
  [ "$status" -eq 2 ]
}
