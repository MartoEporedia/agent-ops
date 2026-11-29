#!/usr/bin/env bats
# Autonomous actions (OPS_AUTO_ACTIONS): allowed for the agent without approval,
# rate-limited, audited, always notified.
load helpers

setup() {
  setup_ops
  printf '#!/bin/bash\ncat >> "%s"\n' "$T/notified" > "$T/notify"; chmod +x "$T/notify"
  printf 'OPS_NOTIFY=%s\nOPS_AUTO_STATE=%s/auto\nOPS_AGENT_PROFILE=read-only\nOPS_AUTO_ACTIONS="restart=2/1h"\n' "$T/notify" "$T" >> "$OPS_CONF"
  # emulate sudo: SUDO_USER set, conf path fixed in the copy
  sed -e "s#^  OPS_CONF=/etc/ops/ops.conf#  OPS_CONF=$OPS_CONF#; s#^  OPS_LIB=/usr/local/lib/agent-ops#  OPS_LIB=$OPS_LIB#" "$OPS" > "$T/ops-sudo"
}
agent() { SUDO_USER=agent run bash "$T/ops-sudo" "$@"; }

@test "an autonomous action runs for the agent even with the read-only profile, and is notified" {
  agent restart web-1
  [ "$status" -eq 0 ]
  grep -q "docker restart web-1" "$STUB_LOG"
  grep -q "autonomous action: ops restart web-1 -> ok" "$T/notified"
  grep -q "auto restart web-1 rc=0" "$T/actions.log"
}

@test "the rate limit refuses the action and notifies" {
  agent restart web-1; agent restart web-1
  agent restart web-1
  [ "$status" -eq 4 ]
  grep -q "REFUSED, limit reached" "$T/notified"
  [ "$(grep -c 'docker restart' "$STUB_LOG")" -eq 2 ]
}

@test "commands not in the list keep the profile rules" {
  agent stack-up web
  [ "$status" -eq 3 ]
}

@test "a human running the same command is not rate-limited or reported as autonomous" {
  SUDO_USER=alice run bash "$T/ops-sudo" restart web-1
  [ "$status" -eq 0 ]
  [ ! -e "$T/notified" ]
}

@test "--policy marks autonomous commands, and the renderers allow them" {
  run bash "$OPS" --policy
  [[ "$output" == *$'restart\tchange\treq\tauto'* ]]
  [[ "$output" == *$'stack-up\tchange\treq\t'* ]]
  bash "$OPS" --policy > "$T/policy"
  run python3 "$BATS_TEST_DIRNAME/../harness/render.py" claude-code --policy "$T/policy" --conf "$OPS_CONF"
  [[ "$output" == *'"Bash(sudo ops restart *)"'* ]]
  python3 -c "import json,sys; p=json.load(open(sys.argv[1]))['permissions']; assert 'Bash(sudo ops restart *)' in p['allow'] and 'Bash(sudo ops stack-up *)' in p['deny']" <(printf '%s' "$output")
}

@test "a malformed entry is refused" {
  echo 'OPS_AUTO_ACTIONS="restart=lots"' >> "$OPS_CONF"
  run bash "$OPS" --policy
  [ "$status" -eq 70 ]
}

@test "arguments cannot inject lines into the audit log or the notification" {
  echo 'OPS_AUTO_ACTIONS="notify-test=5/1h"' >> "$OPS_CONF"
  agent restart $'web-1\nFAKE 2026 alice restart everything'
  ! grep -q '^FAKE' "$T/actions.log"
  ! grep -q '^FAKE' "$T/notified" 2>/dev/null
}
