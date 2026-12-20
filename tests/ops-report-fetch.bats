#!/usr/bin/env bats
# The fetch gate: only status / get / export / notify-pr, nothing else.

setup() {
  REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"; export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME/work/daily" "$HOME/work/remediation" "$BATS_TEST_TMPDIR/bin"
  echo "OK" > "$HOME/work/daily/2026-11-28.summary.txt"
  echo "## R1: x" > "$HOME/work/remediation/2026-11-28.md"
  printf '#!/bin/bash\nexit 0\n' > "$BATS_TEST_TMPDIR/bin/logger"; chmod +x "$BATS_TEST_TMPDIR/bin/logger"
  export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  G="$REPO/bin/ops-report-fetch"
}
gate() { SSH_ORIGINAL_COMMAND="$1" run bash "$G"; }

@test "status reports the latest report and whether there are proposals" {
  gate status
  [ "$status" -eq 0 ]; [[ "$output" == *"latest: 2026-11-28"* ]]; [[ "$output" == *"remediation: yes"* ]]
}
@test "get returns the files of a day" {
  gate "get 2026-11-28 summary"; [ "$output" = "OK" ]
  gate "get 2026-11-28 remediation"; [[ "$output" == "## R1"* ]]
}
@test "shell commands, traversal and extra arguments are refused" {
  for c in "id" "export all" "export; id" "cat /etc/passwd" "get ../../etc/passwd summary" "get 2026-11-28 ../x" "get 2026-11-28 summary extra" "status now" ""; do
    gate "$c"; [ "$status" -eq 2 ]
  done
}
@test "a symlinked report is not followed" {
  rm "$HOME/work/daily/2026-11-28.summary.txt"; ln -s /etc/passwd "$HOME/work/daily/2026-11-28.summary.txt"
  gate "get 2026-11-28 summary"; [ "$status" -eq 3 ]; [[ "$output" != *root:* ]]
}
@test "notify-pr is refused without an owner or for another owner" {
  gate "notify-pr 2026-11-28 R1 https://github.com/evil/repo/pull/1"; [ "$status" -eq 2 ]
}
@test "export runs only ops export through sudo" {
  printf '#!/bin/bash\necho "sudo $*"\n' > "$BATS_TEST_TMPDIR/bin/sudo"; chmod +x "$BATS_TEST_TMPDIR/bin/sudo"
  gate export
  [ "$status" -eq 0 ]; [ "$output" = "sudo -n /usr/local/sbin/ops export" ]
}
