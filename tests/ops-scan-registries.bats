#!/usr/bin/env bats
# ops-scan target "registries": ECR, GHCR, OCIR backends with stub aws/curl/oci/trivy.
# Checks listing, labels, credentials (never in argv, one entry per host), the SBOM cache
# and carry-over of findings when a registry cannot be listed.

D1=1111111111111111111111111111111111111111111111111111111111111111
D2=2222222222222222222222222222222222222222222222222222222222222222
D3=3333333333333333333333333333333333333333333333333333333333333333
D4=4444444444444444444444444444444444444444444444444444444444444444
ECR=123456789012.dkr.ecr.eu-west-1.amazonaws.com

setup() {
  REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"; T="$BATS_TEST_TMPDIR"
  mkdir -p "$T/bin" "$T/var/reports" "$T/lib/scan" "$T/lib/registry" "$T/tmp"
  cp "$REPO"/lib/registry/*.sh "$T/lib/registry/"
  cat > "$T/bin/aws" <<STUB
#!/bin/bash
echo "aws \$*" >> "\$STUB_LOG"
[[ -e "$T/aws-fail" ]] && { echo "An error occurred (AccessDeniedException) when calling DescribeRepositories" >&2; exit 254; }
case "\$*" in
  *describe-repositories*) echo '{"repositories":[{"repositoryName":"api","repositoryUri":"$ECR/api"},{"repositoryName":"tools/old","repositoryUri":"$ECR/tools/old"}]}' ;;
  *"--repository-name api "*) echo '{"imageDetails":[
      {"imageDigest":"sha256:$D1","imageTags":["v1"],"imagePushedAt":"2026-12-01T10:00:00+00:00"},
      {"imageDigest":"sha256:$D2","imageTags":["v2","latest"],"imagePushedAt":"2026-12-08T10:00:00+00:00"}]}' ;;
  *"--repository-name tools/old "*) echo '{"imageDetails":[{"imageDigest":"sha256:$D3","imageTags":["x"],"imagePushedAt":"2025-01-01T00:00:00+00:00"}]}' ;;
  *get-login-password*) echo "ECR-SECRET-PW" ;;
esac
STUB
  cat > "$T/bin/curl" <<STUB
#!/bin/bash
echo "curl \$*" >> "\$STUB_LOG"
for a in "\$@"; do [[ \$a == @* ]] && cat "\${a#@}" >> "$T/curl-headers"; done
case "\$*" in
  *cisa.gov*) exit 22 ;;
  *"/orgs/acme/packages?"*) echo '[{"name":"web"},{"name":"bad name"}]' ;;
  *"/orgs/acme/packages/container/web/versions"*) echo '[
      {"name":"sha256:$D4","created_at":"2026-12-09T00:00:00Z","metadata":{"container":{"tags":["2.0"]}}},
      {"name":"sha256:$D2","created_at":"2026-10-01T00:00:00Z","metadata":{"container":{"tags":["1.0"]}}},
      {"name":"sha256:$D1","created_at":"2026-11-01T00:00:00Z","metadata":{"container":{"tags":[]}}}]' ;;
  *"https://dtrack.test/api/v1/bom") [[ -e "$T/dtrack-fail" ]] && { echo "curl: (22) The requested URL returned error: 401" >&2; exit 22; }
     echo '{"token":"t"}' ;;
  *) exit 22 ;;
esac
STUB
  cat > "$T/bin/oci" <<STUB
#!/bin/bash
echo "oci \$*" >> "\$STUB_LOG"
case "\$*" in
  *"os ns get"*) echo "frxyz" ;;
  *"container image list"*) echo '{"data":{"items":[
      {"repository-name":"svc/app","digest":"sha256:$D3","version":"1.4","time-created":"2026-12-05T00:00:00+00:00"},
      {"repository-name":"svc/app","digest":"sha256:$D1","version":"1.3","time-created":"2026-11-05T00:00:00+00:00"},
      {"repository-name":"svc/app","digest":"sha256:$D2","version":null,"time-created":"2026-12-09T00:00:00+00:00"}]}}' ;;
  *raw-request*) echo '{"data":{"token":"OCIR-SECRET-TOKEN"},"status":"200 OK"}' ;;
esac
STUB
  cat > "$T/bin/trivy" <<'STUB'
#!/bin/bash
echo "trivy $*" >> "$STUB_LOG"
case "$1" in
  image)
    [[ -n "${DOCKER_CONFIG:-}" ]] && cp "$DOCKER_CONFIG/config.json" "$STUB_DIR/docker-config.json"
    out=$(sed -n 's/.*--output \([^ ]*\).*/\1/p' <<<"$*"); ref="${@: -1}"
    [[ $ref == *"${FAIL_DIGEST:-none}"* ]] && { echo "FATAL remote error: MANIFEST_UNKNOWN" >&2; exit 1; }
    [[ $ref == *"${ARM_ONLY:-none}"* && "$*" != *"--platform linux/arm64"* ]] && {
      printf 'FATAL error\n\t* remote error: no child with platform linux/amd64 in index %s\n' "$ref" >&2; exit 1; }
    echo "{\"sbom\":\"$ref\"}" > "$out" ;;
  sbom) jq '{Results:[{Target:"t",Vulnerabilities:[{VulnerabilityID:("CVE-" + (.sbom|split("@sha256:")[1][0:4])),PkgName:"openssl",InstalledVersion:"1",FixedVersion:"2",Severity:"HIGH"}]}]}' "${@: -1}" ;;
  rootfs) echo "unexpected host scan" >&2; exit 1 ;;
  version) echo '{}' ;;
esac
STUB
  printf '#!/bin/bash\necho "docker $*" >> "$STUB_LOG"\n' > "$T/bin/docker"
  chmod +x "$T/bin/"*
  echo "ghp_TESTTOKEN" > "$T/ghcr.token"; chmod 600 "$T/ghcr.token"
  export TMPDIR="$T/tmp" STUB_LOG="$T/stub.log" STUB_DIR="$T" PATH="$T/bin:$PATH" OPS_CONF="$T/ops.conf" OPS_LIB="$T/lib"
  cat > "$OPS_CONF" <<CONF
OPS_REPORTS=$T/var/reports
OPS_SCAN_TARGETS=registries
OPS_SCAN_ECR_REGION=eu-west-1
OPS_SCAN_GHCR_OWNERS="orgs/acme"
OPS_SCAN_GHCR_TOKEN_FILE=$T/ghcr.token
OPS_SCAN_OCIR_COMPARTMENT=ocid1.compartment.oc1..aaaa
OPS_SCAN_OCIR_HOST=fra.ocir.io
CONF
}

@test "ecr: newest tagged image per repository, pulled by digest from the registry, labelled by tag" {
  echo 'OPS_SCAN_REGISTRIES=ecr' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  [ "$status" -eq 0 ]
  grep -q "trivy image .*--image-src remote .*$ECR/api@sha256:$D2" "$STUB_LOG"
  ! grep -q "sha256:$D1" "$STUB_LOG" || false
  grep -q "\"where\":\"image:$ECR/api:latest\".*\"src\":\"registry:ecr\"" "$T/var/reports/cve.jsonl"
  grep -q "\"where\":\"image:$ECR/tools/old:x\"" "$T/var/reports/cve.jsonl"
  grep -qP '^ok\tregistry:ecr\t2 images' "$T/var/reports/coverage.txt"
  grep -qP "^ok\t$ECR/api:latest" "$T/var/reports/coverage.txt"
  ! grep -q "rootfs\|docker" "$STUB_LOG" || false   # registries only: no host, no daemon
}

@test "credentials: per-host docker config, never on a command line, removed after the run" {
  echo 'OPS_SCAN_REGISTRIES="ecr ghcr ocir"' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  [ "$status" -eq 0 ]
  ! grep -q "ECR-SECRET-PW\|ghp_TESTTOKEN\|OCIR-SECRET-TOKEN" "$STUB_LOG" || false
  jq -e --arg h "$ECR" '.auths | keys == ([$h, "fra.ocir.io", "ghcr.io"] | sort)' "$T/docker-config.json"
  [ "$(jq -r --arg h "$ECR" '.auths[$h].auth' "$T/docker-config.json" | base64 -d)" = "AWS:ECR-SECRET-PW" ]
  [ "$(jq -r '.auths["ghcr.io"].auth' "$T/docker-config.json" | base64 -d)" = "agent-ops:ghp_TESTTOKEN" ]
  [ "$(jq -r '.auths["fra.ocir.io"].auth' "$T/docker-config.json" | base64 -d)" = "BEARER_TOKEN:OCIR-SECRET-TOKEN" ]
  grep -q "Authorization: Bearer ghp_TESTTOKEN" "$T/curl-headers"
  [ -z "$(ls -A "$T/tmp")" ]   # the run's temp dir, docker config included, is gone
  ! grep -rq "SECRET\|ghp_" "$T/var" || false
}

@test "ghcr: org packages, newest tagged version, invalid package names ignored" {
  echo 'OPS_SCAN_REGISTRIES=ghcr' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  grep -q "trivy image .*ghcr.io/acme/web@sha256:$D4" "$STUB_LOG"
  grep -q '"where":"image:ghcr.io/acme/web:2.0"' "$T/var/reports/cve.jsonl"
  ! grep -q "trivy image .*sha256:$D2" "$STUB_LOG" || false   # older tag
  ! grep -q "trivy image .*sha256:$D1" "$STUB_LOG" || false   # untagged
  ! grep -q "bad name" "$STUB_LOG" || false
  echo 'OPS_SCAN_REGISTRY_LATEST=3' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  grep -q '"where":"image:ghcr.io/acme/web:1.0"' "$T/var/reports/cve.jsonl"
  ! grep -q "trivy image .*sha256:$D1" "$STUB_LOG" || false   # untagged, never
}

@test "ocir: instance principal, namespace in the path, untagged images skipped" {
  echo 'OPS_SCAN_REGISTRIES=ocir' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  grep -q "oci os ns get --auth instance_principal" "$STUB_LOG"
  grep -q "trivy image .*fra.ocir.io/frxyz/svc/app@sha256:$D3" "$STUB_LOG"
  ! grep -q "trivy image .*sha256:$D2" "$STUB_LOG" || false
  grep -q '"where":"image:fra.ocir.io/frxyz/svc/app:1.4"' "$T/var/reports/cve.jsonl"
}

@test "the SBOM of a digest is reused the next night; SBOMs of vanished digests are removed" {
  echo 'OPS_SCAN_REGISTRIES=ecr' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  [ -s "$T/var/sbom/$D2.cdx.json" ]
  echo '{}' > "$T/var/sbom/$(printf 9%.0s {1..64}).cdx.json"
  : > "$STUB_LOG"
  run bash "$REPO/bin/ops-scan"
  ! grep -q "trivy image" "$STUB_LOG" || false
  grep -q "trivy sbom .*$D2.cdx.json" "$STUB_LOG"
  grep -q -- "trivy sbom .*--list-all-pkgs" "$STUB_LOG"   # source packages for grouping
  [ ! -e "$T/var/sbom/$(printf 9%.0s {1..64}).cdx.json" ]
  grep -q "CVE-2222" "$T/var/reports/cve.jsonl"
}

@test "an SBOM older than OPS_SCAN_SBOM_DAYS is regenerated" {
  echo 'OPS_SCAN_REGISTRIES=ecr' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  touch -d '40 days ago' "$T/var/sbom/$D2.cdx.json"
  : > "$STUB_LOG"
  run bash "$REPO/bin/ops-scan"
  grep -q "trivy image .*sha256:$D2" "$STUB_LOG"
}

@test "a registry that cannot be listed keeps last night's findings and its SBOMs" {
  echo 'OPS_SCAN_REGISTRIES="ecr ghcr"' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  touch "$T/aws-fail"
  run bash "$REPO/bin/ops-scan"
  [ "$status" -eq 0 ]
  grep -qP '^ERROR\tregistry:ecr\t.*AccessDenied' "$T/var/reports/coverage.txt"
  grep -qP '^ok\tregistry:ghcr' "$T/var/reports/coverage.txt"
  grep -q "\"where\":\"image:$ECR/api:latest\"" "$T/var/reports/cve.jsonl"
  grep -q '"where":"image:ghcr.io/acme/web:2.0"' "$T/var/reports/cve.jsonl"
  [ -s "$T/var/sbom/$D2.cdx.json" ]
  grep -q "== registry:ecr" "$T/var/reports/scan-errors.txt"
}

@test "an image that cannot be pulled is retried, reported, and keeps its old findings" {
  echo 'OPS_SCAN_REGISTRIES=ghcr' >> "$OPS_CONF"
  echo '{"where":"image:ghcr.io/acme/web:2.0","id":"CVE-OLD","pkg":"p","installed":"1","fixed":"","severity":"CRITICAL","title":"","src":"registry:ghcr"}' > "$T/var/reports/cve.jsonl"
  FAIL_DIGEST=$D4 run bash "$REPO/bin/ops-scan"
  [ "$(grep -c "trivy image .*sha256:$D4" "$STUB_LOG")" -eq 2 ]
  grep -qP '^ERROR\tghcr.io/acme/web:2.0\t.*MANIFEST_UNKNOWN' "$T/var/reports/coverage.txt"
  grep -q CVE-OLD "$T/var/reports/cve.jsonl"
}

@test "an arm64-only multi-arch image is scanned with the other platform" {
  echo 'OPS_SCAN_REGISTRIES=ghcr' >> "$OPS_CONF"
  ARM_ONLY=$D4 run bash "$REPO/bin/ops-scan"
  grep -q "trivy image .*--platform linux/arm64 .*sha256:$D4" "$STUB_LOG"
  grep -qP '^ok\tghcr.io/acme/web:2.0' "$T/var/reports/coverage.txt"
}

@test "error lines in coverage stay three tab-separated columns" {
  echo 'OPS_SCAN_REGISTRIES=ghcr' >> "$OPS_CONF"
  printf 'OPS_SCAN_REGISTRY_PLATFORM=linux/arm64\n' >> "$OPS_CONF"
  FAIL_DIGEST=$D4 run bash "$REPO/bin/ops-scan"
  ! grep -q "platform linux/amd64" "$STUB_LOG" || false   # a pull error is not a platform error
  [ "$(awk -F'\t' '/^ERROR/ {print NF}' "$T/var/reports/coverage.txt")" = 3 ]
}

@test "include/exclude filters and an unknown backend" {
  printf 'OPS_SCAN_REGISTRIES="ecr nope"\nOPS_SCAN_REGISTRY_EXCLUDE="/tools/"\n' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  ! grep -q "trivy image .*tools/old" "$STUB_LOG" || false
  grep -q "trivy image .*$ECR/api@" "$STUB_LOG"
  grep -qP '^ERROR\tregistry:nope\tunknown registry backend' "$T/var/reports/coverage.txt"
}

@test "the include filter applies to every backend" {
  printf 'OPS_SCAN_REGISTRIES="ecr ghcr ocir"\nOPS_SCAN_REGISTRY_INCLUDE="/(api|web)$"\n' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  grep -q "trivy image .*$ECR/api@" "$STUB_LOG"
  grep -q "trivy image .*ghcr.io/acme/web@" "$STUB_LOG"
  ! grep -q "trivy image .*tools/old" "$STUB_LOG" || false
  ! grep -q "trivy image .*ocir.io" "$STUB_LOG" || false
  sed -i 's#(api|web)#(api|app)#' "$OPS_CONF"; : > "$STUB_LOG"
  run bash "$REPO/bin/ops-scan"
  grep -q "trivy image .*fra.ocir.io/frxyz/svc/app@" "$STUB_LOG"
  ! grep -q '"where":"image:ghcr.io' "$T/var/reports/cve.jsonl" || false
}

@test "OPS_SCAN_REGISTRY_LATEST scans more versions per repository" {
  printf 'OPS_SCAN_REGISTRIES=ecr\nOPS_SCAN_REGISTRY_LATEST=2\n' >> "$OPS_CONF"
  run bash "$REPO/bin/ops-scan"
  grep -q "trivy image .*$ECR/api@sha256:$D1" "$STUB_LOG"
  grep -q "trivy image .*$ECR/api@sha256:$D2" "$STUB_LOG"
  grep -q "\"where\":\"image:$ECR/api:v1\"" "$T/var/reports/cve.jsonl"
}

@test "missing configuration is a listing error, not a crash" {
  printf 'OPS_SCAN_REGISTRIES="ecr ocir ghcr"\nOPS_SCAN_ECR_REGION=\nOPS_SCAN_OCIR_HOST=\nOPS_SCAN_GHCR_OWNERS=\n' >> "$OPS_CONF"
  AWS_REGION= AWS_DEFAULT_REGION= run bash "$REPO/bin/ops-scan"
  [ "$status" -eq 0 ]
  grep -qP '^ERROR\tregistry:ecr\tOPS_SCAN_ECR_REGION' "$T/var/reports/coverage.txt"
  grep -qP '^ERROR\tregistry:ocir\tOPS_SCAN_OCIR_HOST' "$T/var/reports/coverage.txt"
  grep -qP '^ERROR\tregistry:ghcr\tOPS_SCAN_GHCR_OWNERS' "$T/var/reports/coverage.txt"
}

dtrack_conf() {
  printf 'OPS_SCAN_REGISTRIES=ecr\nOPS_DTRACK_URL=%s\nOPS_DTRACK_KEY_FILE=%s\n' "${1:-https://dtrack.test/}" "$T/dtrack.key" >> "$OPS_CONF"
  echo "odt_aaaaaaaaaaaa" > "$T/dtrack.key"; chmod 600 "$T/dtrack.key"
}

@test "dependency-track: each SBOM uploaded once as host/repo + tag, the key only in a header file" {
  dtrack_conf
  run bash "$REPO/bin/ops-scan"
  [ "$status" -eq 0 ]
  [ "$(grep -c 'api/v1/bom' "$STUB_LOG")" -eq 2 ]
  grep -q -- "--form-string projectName=$ECR/api --form-string projectVersion=latest .*bom=@$T/var/sbom/$D2.cdx.json" "$STUB_LOG"
  grep -q -- "--form-string projectName=$ECR/tools/old --form-string projectVersion=x " "$STUB_LOG"
  grep -q -- "--form-string autoCreate=true" "$STUB_LOG"
  ! grep -q odt_aaaa "$STUB_LOG" || false
  grep -qx "X-Api-Key: odt_aaaaaaaaaaaa" "$T/curl-headers"
  grep -q $'^ok\texport:dtrack\t2 uploaded, 0 unchanged$' "$T/var/reports/coverage.txt"
  : > "$STUB_LOG"
  run bash "$REPO/bin/ops-scan"
  ! grep -q 'api/v1/bom' "$STUB_LOG" || false
  grep -q $'^ok\texport:dtrack\t0 uploaded, 2 unchanged$' "$T/var/reports/coverage.txt"
}

@test "dependency-track: a failed upload is a warning, keeps the findings, and is retried" {
  dtrack_conf; touch "$T/dtrack-fail"
  run bash "$REPO/bin/ops-scan"
  [ "$status" -eq 0 ]
  grep -q $'^WARN\texport:dtrack\t0 uploaded, 0 unchanged, 2 failed: curl: (22) The requested URL returned error: 401' "$T/var/reports/coverage.txt"
  ! grep -q '^ERROR' "$T/var/reports/coverage.txt" || false
  grep -q "\"where\":\"image:$ECR/api:latest\"" "$T/var/reports/cve.jsonl"
  grep -q "export:dtrack" "$T/var/reports/scan-errors.txt"
  rm "$T/dtrack-fail"
  run bash "$REPO/bin/ops-scan"
  grep -q $'^ok\texport:dtrack\t2 uploaded, 0 unchanged$' "$T/var/reports/coverage.txt"
}

@test "dependency-track: plain http to a remote host and a missing key upload nothing" {
  dtrack_conf http://dtrack.example.com
  run bash "$REPO/bin/ops-scan"
  ! grep -q 'api/v1/bom' "$STUB_LOG" || false
  grep -q $'^WARN\texport:dtrack\tOPS_DTRACK_URL must be https' "$T/var/reports/coverage.txt"
  echo "OPS_DTRACK_URL=https://dtrack.test" >> "$OPS_CONF"; rm "$T/dtrack.key"
  run bash "$REPO/bin/ops-scan"
  ! grep -q 'api/v1/bom' "$STUB_LOG" || false
  grep -q $'^WARN\texport:dtrack\tno API key in ' "$T/var/reports/coverage.txt"
}
