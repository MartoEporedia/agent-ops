#!/usr/bin/env bats
# deploy/fargate/ops-scan-task with stub aws/ops-scan/ops/ops-notify: config from the
# environment, secrets out of the environment, state from S3 first or no scan at all.

setup() {
  REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"; T="$BATS_TEST_TMPDIR"
  mkdir -p "$T/bin" "$T/s3/state/reports"
  cat > "$T/bin/aws" <<'STUB'
#!/bin/bash
echo "aws $*" >> "$STUB_LOG"
[[ -e "$STUB_DIR/s3-fail" ]] && { echo "AccessDenied" >&2; exit 1; }
src=${3/s3:\/\/bucket\/p/$STUB_DIR/s3}; dst=${4/s3:\/\/bucket\/p/$STUB_DIR/s3}
mkdir -p "$dst" && cp -R "$src"/. "$dst"/ 2>/dev/null; exit 0
STUB
  cat > "$T/bin/ops-scan" <<'STUB'
#!/bin/bash
{ echo "ops-scan conf=$OPS_CONF"; env | grep -E 'TOKEN|WEBHOOK|CHAT' ; } >> "$STUB_LOG"
. "$OPS_CONF"
cat "$OPS_REPORTS/cve.jsonl" > "$STUB_DIR/seen-before-scan" 2>/dev/null
printf 'scan: now\nok\tregistry:ecr\t2 images\nok\tacct.dkr.ecr/api:1\n' > "$OPS_REPORTS/coverage.txt"
[[ -n "${NO_ERRORS:-}" ]] || printf 'ERROR\tacct.dkr.ecr/big:2\ttimeout\n' >> "$OPS_REPORTS/coverage.txt"
[[ -n "${DTRACK_WARN:-}" ]] && printf 'WARN\texport:dtrack\t0 uploaded, 0 unchanged, 1 failed: 401\n' >> "$OPS_REPORTS/coverage.txt"
[[ -n "${DTRACK_WARN:-}" ]] || printf 'ok\texport:dtrack\t1 uploaded, 0 unchanged\n' >> "$OPS_REPORTS/coverage.txt"
printf '%s\n' '{"where":"image:acct.dkr.ecr/api:1","id":"CVE-1","pkg":"a","installed":"1","fixed":"2","severity":"CRITICAL","title":""}' \
  '{"where":"image:acct.dkr.ecr/api:1","id":"CVE-2","pkg":"b","installed":"1","fixed":"","severity":"HIGH","title":""}' > "$OPS_REPORTS/cve.jsonl"
echo CVE-1 > "$OPS_REPORTS/kev.txt"
STUB
  printf '#!/bin/bash\necho "ops $*" >> "$STUB_LOG"\n' > "$T/bin/ops"
  printf '#!/bin/bash\n{ echo "notify env=$OPS_NOTIFY_ENV"; cat; } >> "$STUB_DIR/notified"\n' > "$T/bin/ops-notify"
  chmod +x "$T/bin/"*
  export STUB_LOG="$T/stub.log" STUB_DIR="$T" PATH="$T/bin:$PATH" \
    OPS_TASK_ETC="$T/etc" OPS_TASK_STATE_DIR="$T/state" OPS_TASK_STATE_URI=s3://bucket/p
}

@test "ops.conf: defaults, then the task's OPS_* variables; task-only variables left out" {
  OPS_SCAN_REGISTRIES="ecr ghcr" OPS_SCAN_REGISTRY_INCLUDE='/(api|web)$' OPS_SCAN_TARGETS=registries \
    run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 0 ]
  grep -qx "OPS_SCAN_REGISTRIES='ecr ghcr'" "$T/etc/ops.conf"
  grep -qx "OPS_SCAN_REGISTRY_INCLUDE='/(api|web)\$'" "$T/etc/ops.conf"
  grep -qx "OPS_REPORTS='$T/state/reports'" "$T/etc/ops.conf"
  ! grep -q "OPS_TASK_\|OPS_NOTIFY" "$T/etc/ops.conf" || false
  ( . "$T/etc/ops.conf"; [ "$OPS_SCAN_REGISTRY_INCLUDE" = '/(api|web)$' ] )
}

@test "a value with a quote is refused before anything runs" {
  OPS_SCAN_REGISTRY_INCLUDE="x'; touch /tmp/pwned; '" run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 2 ]
  ! grep -q ops-scan "$STUB_LOG" 2>/dev/null || false
}

@test "secrets become root-only files and never reach ops-scan's environment" {
  OPS_GHCR_TOKEN=ghp_SECRET OPS_DTRACK_KEY=odt_SECRET OPS_DTRACK_URL=https://dtrack.test OPS_NOTIFY_KIND=telegram TELEGRAM_BOT_TOKEN=bot:SECRET TELEGRAM_CHAT_ID=42 \
    run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 0 ]
  [ "$(cat "$T/etc/ghcr.token")" = ghp_SECRET ]
  [ "$(stat -c %a "$T/etc/ghcr.token")" = 600 ]
  grep -qx "OPS_SCAN_GHCR_TOKEN_FILE='$T/etc/ghcr.token'" "$T/etc/ops.conf"
  [ "$(cat "$T/etc/dtrack.key")" = odt_SECRET ]
  [ "$(stat -c %a "$T/etc/dtrack.key")" = 600 ]
  grep -qx "OPS_DTRACK_KEY_FILE='$T/etc/dtrack.key'" "$T/etc/ops.conf"
  grep -qx "OPS_DTRACK_URL='https://dtrack.test'" "$T/etc/ops.conf"
  grep -qx "TELEGRAM_BOT_TOKEN='bot:SECRET'" "$T/etc/notify.env"
  ! grep -q SECRET "$STUB_LOG" || false
  ! grep -q SECRET "$T/etc/ops.conf" || false
}

@test "last night's state comes from S3 before the scan and goes back after it" {
  echo '{"where":"image:old","id":"CVE-OLD"}' > "$T/s3/state/reports/cve.jsonl"
  run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 0 ]
  grep -q CVE-OLD "$T/seen-before-scan"
  grep -q CVE-1 "$T/s3/state/reports/cve.jsonl"
  ls "$T/s3/reports/"*/cve.jsonl
  grep -q -- "--delete" "$STUB_LOG"
}

@test "if the state cannot be read, nothing is scanned and the task fails" {
  touch "$T/s3-fail"
  run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 1 ]
  ! grep -q "^ops-scan" "$STUB_LOG" || false
}

@test "summary per image with KEV and coverage errors goes to the notifier" {
  OPS_NOTIFY_KIND=webhook OPS_WEBHOOK_URL=https://example.invalid/h run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 0 ]
  grep -q "1 images ok, 1 errors" "$T/notified"
  grep -q "NOT SCANNED acct.dkr.ecr/big:2" "$T/notified"
  grep -q "acct.dkr.ecr/api:1: 1 critical, 1 high, 1 with a fix, KEV: CVE-1" "$T/notified"
  grep -q "reports: s3://bucket/p/reports/" "$T/notified"
  grep -qx "ops cve" "$STUB_LOG"
}

@test "a night without coverage errors still gets the per-image summary" {
  NO_ERRORS=1 run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 0 ]
  [[ "$output" == *"1 images ok, 0 errors"* ]]
  [[ "$output" == *"acct.dkr.ecr/api:1: 1 critical, 1 high"* ]]
}

@test "without a state URI and a notifier it still scans and prints the summary" {
  unset OPS_TASK_STATE_URI
  run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 0 ]
  [[ "$output" == *"1 critical, 1 high"* ]]
  [ ! -e "$T/notified" ]
  ! grep -q "^aws" "$STUB_LOG" || false
}

@test "a bad state URI is refused" {
  OPS_TASK_STATE_URI='s3://Bad_Bucket/x;y' run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 2 ]
}

@test "a failed Dependency-Track upload is a warning in the summary, not an image" {
  DTRACK_WARN=1 OPS_NOTIFY_KIND=webhook OPS_WEBHOOK_URL=https://example.invalid/h run "$REPO/deploy/fargate/ops-scan-task"
  [ "$status" -eq 0 ]
  grep -q "1 images ok, 1 errors" "$T/notified"
  grep -q "WARNING export:dtrack" "$T/notified"
}
