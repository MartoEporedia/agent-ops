# shellcheck shell=bash
# Registry backend ghcr (sourced by ops-scan): GitHub Container Registry.
# Credentials: a token with read:packages in a root-only file (never in ops.conf).
#   OPS_SCAN_GHCR_OWNERS      "orgs/my-org users/my-user" (the GitHub API path of each owner)
#   OPS_SCAN_GHCR_TOKEN_FILE  default /etc/ops/ghcr.token (0600)
#   OPS_SCAN_GHCR_USER        user name for the registry login (default agent-ops)
#   OPS_SCAN_GHCR_API         default https://api.github.com
registry_ghcr() {
  local tf="${OPS_SCAN_GHCR_TOKEN_FILE:-/etc/ops/ghcr.token}" api="${OPS_SCAN_GHCR_API:-https://api.github.com}"
  local owner login page pkg enc
  [[ -n "${OPS_SCAN_GHCR_OWNERS:-}" ]] || { echo "OPS_SCAN_GHCR_OWNERS not set" >&2; return 1; }
  [[ -r "$tf" && -s "$tf" ]] || { echo "token file $tf missing or empty" >&2; return 1; }
  # the token reaches curl through a header file, never through argv
  { printf 'Authorization: Bearer '; tr -d '\r\n' < "$tf"; printf '\nX-GitHub-Api-Version: 2022-11-28\nAccept: application/vnd.github+json\n'; } > "$TMP/ghcr.hdr"
  _ghcr_get() { curl -fsS --max-time 60 -H @"$TMP/ghcr.hdr" "$api$1"; }
  for owner in $OPS_SCAN_GHCR_OWNERS; do
    [[ "$owner" =~ ^(orgs|users)/[A-Za-z0-9-]+$ ]] || { echo "bad owner '$owner' (orgs/NAME or users/NAME)" >&2; return 1; }
    login=$(tr '[:upper:]' '[:lower:]' <<< "${owner#*/}")
    : > "$TMP/ghcr-pkgs.txt"
    for page in $(seq 1 50); do
      _ghcr_get "/$owner/packages?package_type=container&per_page=100&page=$page" > "$TMP/ghcr-page.json" || return 1
      jq -r '.[]?.name' "$TMP/ghcr-page.json" >> "$TMP/ghcr-pkgs.txt"
      [[ $(jq 'length' "$TMP/ghcr-page.json") -lt 100 ]] && break
    done
    while read -r pkg; do
      [[ "$pkg" =~ ^[a-z0-9][a-z0-9._/-]*$ ]] || continue
      reg_wanted "ghcr.io/$login/$pkg" || continue
      enc="${pkg//\//%2F}"
      _ghcr_get "/$owner/packages/container/$enc/versions?per_page=100" > "$TMP/ghcr-versions.json" || return 1
      jq -r --arg img "ghcr.io/$login/$pkg" --argjson n "$REG_LATEST" '
        [.[]? | select((.metadata.container.tags // []) | length > 0)]
        | sort_by(.created_at) | reverse | .[:$n][]
        | [("\($img)@\(.name)"), ("\($img):\(.metadata.container.tags | sort | .[0])")] | @tsv' \
        "$TMP/ghcr-versions.json" | while IFS=$'\t' read -r ref label; do reg_image ghcr "$ref" "$label"; done
    done < "$TMP/ghcr-pkgs.txt"
  done
  tr -d '\r\n' < "$tf" | reg_auth ghcr.io "${OPS_SCAN_GHCR_USER:-agent-ops}"
}
