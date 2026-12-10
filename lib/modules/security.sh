# shellcheck shell=bash
# Module security: summaries of the nightly ops-scan (CVE, KEV, coverage, accepted
# risks), software inventory, registry tags of running images.

OPS_ACCEPTED="${OPS_ACCEPTED:-/etc/ops/accepted-risks.tsv}"

# Accepted risks (the operator's decision): adds a column "accepted until <date>"
# to `ops cve` lines that match an unexpired entry. File format, tab-separated:
#   CVE-or-*  package-glob  where-glob  until(YYYY-MM-DD)  reason
accepted() {
  python3 -c '
import sys, fnmatch, datetime, signal
signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # `ops cve | head` must not print a traceback
today = datetime.date.today().isoformat(); rules = []
try:
    for l in open(sys.argv[1]):
        if l.startswith("#") or not l.strip(): continue
        p = l.rstrip("\n").split("\t")
        if len(p) >= 4 and p[3] >= today: rules.append(p)
except OSError: pass
for l in sys.stdin:
    c = l.rstrip("\n").split("\t")
    m = next((r for r in rules if len(c) >= 6 and r[0] in ("*", c[1])
              and fnmatch.fnmatch(c[2], r[1]) and fnmatch.fnmatch(c[5], r[2])), None)
    print(l.rstrip("\n") + ("\taccepted until " + m[3] if m else ""))
' "$OPS_ACCEPTED"
}

ops_cve() {  # ops cve [CRITICAL|HIGH] [all] → last nightly scan (all = no 300-line cap)
  local sev="${1:-}" lim=300 f="$OPS_REPORTS/cve.jsonl" cov="$OPS_REPORTS/coverage.txt" kev="$OPS_REPORTS/kev.txt"
  [[ -z "$sev" || "$sev" =~ ^(CRITICAL|HIGH)$ ]] || need false
  [[ -z "${2:-}" || "$2" == all ]] || need false
  [[ "${2:-}" == all ]] && lim=100000
  [[ -s $f ]] || { echo "no scan yet (ops-scan runs at $OPS_SCAN_TIME)"; return 0; }
  echo "scan: $(stat -c %y "$f" | cut -d. -f1)"
  if [[ -s $cov ]] && grep -q '^ERROR' "$cov"; then
    echo "WARNING: images NOT scanned last night (their lines come from the previous scan; details: ops scan-errors):"
    grep '^ERROR' "$cov" | sed 's/^/  /'
  fi
  jq -r --arg s "$sev" 'select($s == "" or .severity == $s) | [.severity, .id, .pkg, .installed,
      (if .fixed == "" then "no fix" else "fix " + .fixed end), .where] | @tsv' "$f" \
    | sort -u | sort -k1,1 -k2,2 \
    | awk -F'\t' -v OFS='\t' 'FILENAME==ARGV[1]{k[$1]; next} {print $0, (($2 in k) ? "KEV" : "")}' \
        "$([[ -s $kev ]] && echo "$kev" || echo /dev/null)" - \
    | accepted | head -n "$lim" || true
  echo; echo "totals:"; jq -r '.severity' "$f" | sort | uniq -c
  if [[ -s $kev ]]; then echo "KEV = in the CISA catalog of exploited CVEs (updated $(stat -c %y "$kev" | cut -d' ' -f1))"
  else echo "CISA KEV catalog unavailable: KEV column empty"; fi
}
ops_scan_errors() {
  cat "$OPS_REPORTS/coverage.txt" 2>/dev/null || echo "coverage not recorded"
  echo; tail -100 "$OPS_REPORTS/scan-errors.txt" 2>/dev/null | redact || true
}
ops_inventory() { cat "$OPS_REPORTS/inventory.txt" 2>/dev/null || echo "no scan yet"; }

# Registry tags of a RUNNING image (no arbitrary names): newest tags and whether the
# running tag moved upstream. Only names, dates and digests reach the agent.
ops_upstream() {
  local img="${1:-}" ref repo tag reg local_digest cid id cfg js tok
  docker ps --format '{{.Image}}' | grep -qxF -- "$img" || { echo "image not running: $img (see: ops ps)" >&2; exit 2; }
  ref="$img"; tag=latest
  [[ "${ref##*/}" == *:* ]] && { tag="${ref##*:}"; ref="${ref%:*}"; }
  if [[ -n "$OPS_OWN_REGISTRY" && "$ref/" == "$OPS_OWN_REGISTRY"* ]]; then
    echo "image built by your own CI ($OPS_OWN_REGISTRY): the fix goes in its repository (Dockerfile/dependencies)"; return
  fi
  case "$ref" in
    ghcr.io/*)  reg=ghcr; repo="${ref#ghcr.io/}" ;;
    docker.io/*) reg=hub; repo="${ref#docker.io/}"; [[ $repo == */* ]] || repo="library/$repo" ;;
    */*/*)      echo "registry not supported: $ref"; return ;;
    */*)        reg=hub; repo="$ref" ;;
    *)          reg=hub; repo="library/$ref" ;;
  esac
  # The name may not exist locally (composes pinning tag@sha256 leave the image
  # untagged): inspect the image of a container that runs it.
  cid=$(docker ps --format '{{.ID}} {{.Image}}' | awk -v i="$img" '$2 == i {print $1; exit}')
  id=$(docker inspect -f '{{.Image}}' "$cid"); cfg=$(docker inspect -f '{{.Config.Image}}' "$cid")
  local_digest=$(grep -oE 'sha256:[0-9a-f]{64}' <<<"$cfg" || true)
  [[ -n $local_digest ]] || local_digest=$(docker image inspect "$id" -f '{{range .RepoDigests}}{{.}} {{end}}' 2>/dev/null \
    | grep -oE 'sha256:[0-9a-f]{64}' | head -1 || true)
  echo "running: $img (created $(docker image inspect "$id" -f '{{.Created}}' | cut -c1-10), digest ${local_digest:-unknown})"
  case $reg in
    hub)
      js=$(curl -fsS --max-time 20 "https://hub.docker.com/v2/repositories/$repo/tags?page_size=25&ordering=last_updated" 2>/dev/null) || {
        if [[ $repo == library/* ]]; then echo "no Docker Hub repository: probably a locally built image (the fix goes in its Dockerfile)"
        else echo "Docker Hub unreachable or repository not found"; fi
        return; }
      echo "newest tags (name, updated, digest):"
      jq -r --arg t "$tag" --arg d "$local_digest" '.results[] |
          [.name, (.last_updated // "" | .[0:10]), (.digest // "" | .[0:19]),
           (if .name == $t then (if $d == "" then "<- tag in use" elif .digest == $d then "<- in use, same"
              else "<- in use, CONTENT CHANGED upstream" end) else "" end)] | @tsv' <<<"$js" \
        | grep -E $'^[A-Za-z0-9._-]{1,80}\t' || echo "no tags"
      ;;
    ghcr)
      tok=$(curl -fsS --max-time 20 "https://ghcr.io/token?scope=repository:$repo:pull" | jq -r .token) || { echo "ghcr unreachable"; return; }
      curl -fsS --max-time 20 -H "Authorization: Bearer $tok" "https://ghcr.io/v2/$repo/tags/list?n=1000" \
        | jq -r '.tags[]' | grep -E '^[A-Za-z0-9._-]{1,80}$' | sort -V | tail -25 || echo "no tags"
      ;;
  esac
}

ops_html() { echo "ops html needs the Go implementation of ops (OPS_IMPL=go)" >&2; return 2; }
ops_scan_summary() { echo "ops scan-summary needs the Go implementation of ops (OPS_IMPL=go)" >&2; return 2; }

cmd cve         read opt ops_cve         "[CRITICAL|HIGH] [all]: last nightly scan, KEV, accepted risks"
cmd scan-errors read none ops_scan_errors "coverage and trivy errors of the last scan"
cmd inventory   read none ops_inventory   "software the scanners miss (kernel, packages, listening)"
cmd html        read none ops_html       "the last scan as a self-contained HTML page, on stdout"
cmd scan-summary read none ops_scan_summary "the last scan as one JSON line (ops-scan appends it to history.jsonl)"
cmd upstream    read req ops_upstream    "<image>: newest registry tags of a running image"
