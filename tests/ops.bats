#!/usr/bin/env bats
load helpers

setup() { setup_ops; }

@test "--policy lists every command with class and arg shape, plus the profile" {
  run "$OPS" --policy
  [ "$status" -eq 0 ]
  [[ "$output" == *$'status\tread\tnone'* ]]
  [[ "$output" == *$'restart\tchange\treq'* ]]
  [[ "$output" == *$'cve\tread\topt'* ]]
  [[ "$output" == *$'profile\task\tagent'* ]]
}

@test "unknown command prints usage and exits 2" {
  run "$OPS" rm -rf /
  [ "$status" -eq 2 ]
  [[ "$output" == *"usage: ops"* ]]
}

@test "command without arguments refuses extra arguments" {
  run "$OPS" ps --all
  [ "$status" -eq 2 ]
  [[ "$output" == *"takes no arguments"* ]]
}

@test "required argument is enforced" {
  run "$OPS" inspect
  [ "$status" -eq 2 ]
}

@test "unknown container is refused before docker is asked to do anything else" {
  run "$OPS" logs nope
  [ "$status" -eq 2 ]
  [[ "$output" == *"invalid or unknown container"* ]]
  ! grep -q "docker logs" "$STUB_LOG"
}

@test "shell metacharacters in a container name are refused" {
  run "$OPS" logs 'web-1;id'
  [ "$status" -eq 2 ]
}

@test "bad interval is refused" {
  run "$OPS" logs web-1 '1h;id'
  [ "$status" -eq 2 ]
  [[ "$output" == *"invalid interval"* ]]
}

@test "read-only profile refuses change commands for the agent user" {
  echo 'OPS_AGENT_PROFILE=read-only' >> "$OPS_CONF"
  SUDO_USER=agent run env OPS_CONF="$OPS_CONF" OPS_LIB="$OPS_LIB" "$OPS" restart web-1
  # under sudo the conf path is fixed, so emulate with a direct run instead
  run bash -c "SUDO_USER=agent; export SUDO_USER; OPS_CONF='$OPS_CONF' OPS_LIB='$OPS_LIB' bash -c '
    sed -e \"s#^  OPS_CONF=/etc/ops/ops.conf#  OPS_CONF=\$OPS_CONF#; s#^  OPS_LIB=/usr/local/lib/agent-ops#  OPS_LIB=\$OPS_LIB#\" \"$OPS\" > \"$T/ops-sudo\"; bash \"$T/ops-sudo\" restart web-1'"
  [ "$status" -eq 3 ]
  [[ "$output" == *"read-only profile"* ]]
  ! grep -q "docker restart" "$STUB_LOG"
}

@test "read-only profile still allows read commands" {
  echo 'OPS_AGENT_PROFILE=read-only' >> "$OPS_CONF"
  run "$OPS" ps
  [ "$status" -eq 0 ]
}

@test "unknown profile value is treated as read-only for the agent" {
  echo 'OPS_AGENT_PROFILE=yes-please' >> "$OPS_CONF"
  sed -e "s#^  OPS_CONF=/etc/ops/ops.conf#  OPS_CONF=$OPS_CONF#; s#^  OPS_LIB=/usr/local/lib/agent-ops#  OPS_LIB=$OPS_LIB#" "$OPS" > "$T/ops-sudo"
  SUDO_USER=agent run bash "$T/ops-sudo" restart web-1
  [ "$status" -eq 3 ]
}

@test "change commands are audited" {
  run "$OPS" restart web-1
  [ "$status" -eq 0 ]
  grep -q "restart web-1" "$T/actions.log"
}

@test "stack-up pins the running image of the configured container" {
  echo 'OPS_IMAGE_PINS="web=WEB_IMAGE:web-1 other=X:y"' >> "$OPS_CONF"
  cat > "$T/bin/env" <<'STUB'
#!/bin/bash
echo "env $*" >> "$STUB_LOG"
STUB
  chmod +x "$T/bin/env"
  run "$OPS" stack-up web
  [ "$status" -eq 0 ]
  [[ "$output" == *"pinned image: WEB_IMAGE=nginx:1.27"* ]]
  [[ "$output" != *"X="* ]]
}

@test "a module name with path characters is refused" {
  echo 'OPS_MODULES="docker ../../tmp/evil"' >> "$OPS_CONF"
  run "$OPS" ps
  [ "$status" -eq 70 ]
}

@test "unknown module is refused" {
  echo 'OPS_MODULES="docker nope"' >> "$OPS_CONF"
  run "$OPS" ps
  [ "$status" -eq 70 ]
}

@test "cve marks accepted risks and KEV" {
  printf '%s\n' '{"where":"host:usr/bin/x","id":"CVE-1","pkg":"stdlib","installed":"1","fixed":"2","severity":"HIGH","title":""}' \
                '{"where":"image:nginx:1.27","id":"CVE-2","pkg":"zlib","installed":"1","fixed":"","severity":"CRITICAL","title":""}' > "$T/reports/cve.jsonl"
  echo CVE-2 > "$T/reports/kev.txt"
  printf '*\tstdlib\thost:usr/bin/x\t2999-01-01\tvendor binary\n' > "$T/accepted.tsv"
  echo "OPS_ACCEPTED=$T/accepted.tsv" >> "$OPS_CONF"
  run "$OPS" cve
  [ "$status" -eq 0 ]
  [[ "$output" == *$'CVE-1\tstdlib\t1\tfix 2\thost:usr/bin/x\t\taccepted until 2999-01-01'* ]]
  [[ "$output" == *$'CVE-2\tzlib\t1\tno fix\timage:nginx:1.27\tKEV'* ]]
}

@test "cve shows images that were not scanned" {
  echo '{"where":"host:x","id":"CVE-1","pkg":"p","installed":"1","fixed":"","severity":"HIGH","title":""}' > "$T/reports/cve.jsonl"
  printf 'scan: now\nok\thost\nERROR\tbig:1\ttimeout\n' > "$T/reports/coverage.txt"
  run "$OPS" cve
  [[ "$output" == *"images NOT scanned"* ]]
  [[ "$output" == *"big:1"* ]]
}

@test "cve refuses an unknown severity" {
  run "$OPS" cve LOW
  [ "$status" -eq 2 ]
}

@test "certs and logs reached through a symlink are never read as root" {
  mkdir -p "$T/logs" "$T/secret"
  echo "root:HASH:1:0:99999:7:::" > "$T/secret/shadow"
  ln -s "$T/secret/shadow" "$T/logs/error.log"
  mkdir -p "$T/real"; echo "real error line" > "$T/real/error.log"
  ln -s "$T/real" "$T/linkdir"
  printf 'OPS_MODULES="docker system security nginx-logs"\nOPS_NGINX_ERROR_GLOBS="%s %s"\n' "$T/logs/error.log" "$T/linkdir/error.log" >> "$OPS_CONF"
  run "$OPS" nginx-errors 24h
  [ "$status" -eq 0 ]
  [[ "$output" != *HASH* ]]
  [[ "$output" != *"real error line"* ]]
}

@test "secrets commands validate env and key names before calling the helper" {
  printf '#!/bin/bash\necho "helper $*" >> "%s"\n' "$STUB_LOG" > "$T/ops-secrets"; chmod +x "$T/ops-secrets"
  printf 'OPS_MODULES="docker system security secrets"\nOPS_SECRETS=%s\n' "$T/ops-secrets" >> "$OPS_CONF"
  run "$OPS" env-keys '../etc'
  [ "$status" -eq 2 ]
  run bash -c "echo v | '$OPS' env-set app 'BAD-KEY'"
  [ "$status" -eq 2 ]
  run bash -c "echo v | '$OPS' env-set app GOOD extra"
  [ "$status" -eq 2 ]
  ! grep -q helper "$STUB_LOG"
  run "$OPS" env-keys app
  grep -q "helper keys -- app" "$STUB_LOG"
}
