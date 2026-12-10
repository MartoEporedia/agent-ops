#!/usr/bin/env bats
# ops-scan with stub docker/trivy/curl: coverage, retry, carry-forward of findings.

setup() {
  REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"; T="$BATS_TEST_TMPDIR"
  mkdir -p "$T/bin" "$T/reports" "$T/lib/scan"
  cat > "$T/bin/docker" <<'STUB'
#!/bin/bash
case "$1" in
  ps) printf 'c1\nc2\n' ;;
  inspect) for c in "${@:4}"; do case $c in
      c1) echo "sha256:aaa good/app:1@sha256:aaa" ;;
      c2) echo "sha256:bbb big/image:2" ;; esac; done ;;
  version) echo 29.0 ;;
esac
STUB
  cat > "$T/bin/trivy" <<'STUB'
#!/bin/bash
echo "trivy $*" >> "$STUB_LOG"
case "$*" in
  *rootfs*) out=$(sed -n 's/.*--output \([^ ]*\).*/\1/p' <<<"$*"); echo '{"Results":[]}' > "$out" ;;
  *sha256:aaa*) echo '{"Results":[{"Target":"app","Vulnerabilities":[{"VulnerabilityID":"CVE-NEW","PkgName":"lib","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}]}]}' ;;
  *sha256:bbb*) echo "2026-01-01T00:00:00Z FATAL image scan error: context deadline exceeded" >&2; exit 1 ;;
  version*) echo '{}' ;;
esac
STUB
  printf '#!/bin/bash\nexit 22\n' > "$T/bin/curl"
  chmod +x "$T/bin/"*
  export STUB_LOG="$T/stub.log" PATH="$T/bin:$PATH" OPS_CONF="$T/ops.conf" OPS_LIB="$T/lib"
  echo "OPS_REPORTS=$T/reports" > "$OPS_CONF"
}

@test "images are scanned by ID, labelled by configured name without the digest" {
  run bash "$REPO/bin/ops-scan"
  grep -q "trivy image .* sha256:aaa" "$STUB_LOG"
  grep -q '"where":"image:good/app:1"' "$T/reports/cve.jsonl"
}

@test "a failing image is retried with a longer timeout and reported in coverage" {
  run bash "$REPO/bin/ops-scan"
  [ "$(grep -c 'sha256:bbb' "$STUB_LOG")" -eq 2 ]
  grep -q -- "--timeout 30m" "$STUB_LOG"
  grep -qP '^ERROR\tbig/image:2\t.*deadline exceeded' "$T/reports/coverage.txt"
  grep -qP '^ok\tgood/app:1' "$T/reports/coverage.txt"
  grep -q "== big/image:2" "$T/reports/scan-errors.txt"
}

@test "findings of an image that failed are carried over from the previous scan" {
  echo '{"where":"image:big/image:2","id":"CVE-OLD","pkg":"brotli","installed":"1","fixed":"2","severity":"CRITICAL","title":""}' > "$T/reports/cve.jsonl"
  run bash "$REPO/bin/ops-scan"
  grep -q CVE-OLD "$T/reports/cve.jsonl"
  grep -q CVE-NEW "$T/reports/cve.jsonl"
}

@test "the KEV list survives a failed download" {
  echo CVE-1 > "$T/reports/kev.txt"
  run bash "$REPO/bin/ops-scan"
  grep -qx CVE-1 "$T/reports/kev.txt"
}

@test "module scan hooks run only for enabled modules" {
  printf 'echo hook-ran >> "$OUT/inventory.txt"\n' > "$T/lib/scan/demo.sh"
  run bash "$REPO/bin/ops-scan"
  ! grep -q hook-ran "$T/reports/inventory.txt" || false
  echo 'OPS_MODULES="docker demo"' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  grep -q hook-ran "$T/reports/inventory.txt"
}


@test "a failing host scan is retried with twice the timeout and its findings are carried over" {
  sed -i 's#  \*rootfs\*) out=.*#  *rootfs*) echo "FATAL context deadline exceeded" >\&2; exit 1 ;;#' "$T/bin/trivy"
  echo '{"where":"host:ubuntu 24.04","id":"CVE-HOST","pkg":"linux","installed":"1","fixed":"2","severity":"CRITICAL","title":""}' > "$T/reports/cve.jsonl"
  echo 'OPS_SCAN_HOST_TIMEOUT=20m' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  grep -q -- "rootfs.*--timeout 20m" "$STUB_LOG"
  grep -q -- "rootfs.*--timeout 40m" "$STUB_LOG"
  grep -qP '^ERROR\thost\t.*deadline exceeded' "$T/reports/coverage.txt"
  grep -q CVE-HOST "$T/reports/cve.jsonl"
}

@test "the previous scan is kept for the diff and the HTML report is written" {
  echo '{"where":"image:x","id":"CVE-PREV"}' > "$T/reports/cve.jsonl"
  printf '#!/bin/bash\necho "html conf=$OPS_CONF args=$*" >> "$STUB_LOG"; [[ $1 == html ]] && echo "<html>report</html>"\n' > "$T/bin/fake-ops"
  chmod +x "$T/bin/fake-ops"; echo "OPS_HTML_BIN=$T/bin/fake-ops" >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  grep -q CVE-PREV "$T/reports/cve.prev.jsonl"
  grep -q CVE-NEW "$T/reports/cve.jsonl"
  grep -q "html conf=$OPS_CONF args=html" "$STUB_LOG"
  grep -q "<html>report</html>" "$T/reports/report.html"
}

@test "a failing HTML report removes the old page instead of leaving it as current" {
  echo old > "$T/reports/report.html"
  printf '#!/bin/bash\nexit 1\n' > "$T/bin/fake-ops"; chmod +x "$T/bin/fake-ops"
  echo "OPS_HTML_BIN=$T/bin/fake-ops" >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  [ ! -e "$T/reports/report.html" ]
}

@test "each scan appends its summary to history.jsonl, keeping the last 400" {
  for i in $(seq 1 405); do echo "{\"t\":\"old-$i\"}"; done > "$T/reports/history.jsonl"
  printf '#!/bin/bash\n[[ $1 == scan-summary ]] && echo "{\\"t\\":\\"this-scan\\"}"; [[ $1 == html ]] && echo "<html></html>"; true\n' > "$T/bin/fake-ops"
  chmod +x "$T/bin/fake-ops"; echo "OPS_HTML_BIN=$T/bin/fake-ops" >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  [ "$(wc -l < "$T/reports/history.jsonl")" -eq 400 ]
  [ "$(tail -n 1 "$T/reports/history.jsonl")" = '{"t":"this-scan"}' ]
  [ "$(head -n 1 "$T/reports/history.jsonl")" = '{"t":"old-7"}' ]
}

@test "a failing summary leaves the history as it was" {
  echo '{"t":"old"}' > "$T/reports/history.jsonl"
  printf '#!/bin/bash\nexit 1\n' > "$T/bin/fake-ops"; chmod +x "$T/bin/fake-ops"
  echo "OPS_HTML_BIN=$T/bin/fake-ops" >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  [ "$(cat "$T/reports/history.jsonl")" = '{"t":"old"}' ]
}

@test "findings carry class, type, vendor status and the source package of the binary" {
  cat > "$T/bin/trivy" <<'STUB'
#!/bin/bash
echo "trivy $*" >> "$STUB_LOG"
case "$*" in
  *rootfs*) out=$(sed -n 's/.*--output \([^ ]*\).*/\1/p' <<<"$*"); echo '{"Results":[]}' > "$out" ;;
  *sha256:aaa*) echo '{"Results":[{"Target":"app (debian 13.8)","Class":"os-pkgs","Type":"debian",
      "Packages":[{"Name":"libavcodec59","SrcName":"ffmpeg","Identifier":{"UID":"u1"}},{"Name":"zlib1g","Identifier":{"UID":"u2"}}],
      "Vulnerabilities":[
        {"VulnerabilityID":"CVE-A","PkgName":"libavcodec59","PkgIdentifier":{"UID":"u1"},"InstalledVersion":"1","Severity":"HIGH","Status":"will_not_fix"},
        {"VulnerabilityID":"CVE-B","PkgName":"zlib1g","PkgIdentifier":{"UID":"u2"},"InstalledVersion":"1","FixedVersion":"2","Severity":"CRITICAL","Status":"fixed"},
        {"VulnerabilityID":"CVE-C","PkgName":"orphan","InstalledVersion":"1","Severity":"HIGH"}]}]}' ;;
  *) exit 1 ;;
esac
STUB
  run bash "$REPO/bin/ops-scan"
  grep -q -- "trivy image .*--list-all-pkgs" "$STUB_LOG"
  grep -q -- "trivy rootfs .*--list-all-pkgs" "$STUB_LOG"
  grep -q '"id":"CVE-A","pkg":"libavcodec59".*"class":"os-pkgs","type":"debian","srcpkg":"ffmpeg","status":"will_not_fix"' "$T/reports/cve.jsonl"
  grep -q '"id":"CVE-B","pkg":"zlib1g".*"srcpkg":"zlib1g","status":"fixed"' "$T/reports/cve.jsonl"
  grep -q '"id":"CVE-C","pkg":"orphan".*"srcpkg":"orphan","status":""' "$T/reports/cve.jsonl"
}
