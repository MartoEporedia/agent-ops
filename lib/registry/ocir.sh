# shellcheck shell=bash
# Registry backend ocir (sourced by ops-scan): OCI Container Registry, when ops-scan runs
# inside OCI. Credentials: instance principal (compute) or resource principal (container
# instances, functions); no key files. Policy for the dynamic group, e.g.:
#   Allow dynamic-group agent-ops to read repos in compartment <name>
#   OPS_SCAN_OCIR_COMPARTMENT  compartment OCID whose repositories are scanned (subtree included)
#   OPS_SCAN_OCIR_HOST         registry host, e.g. fra.ocir.io or eu-frankfurt-1.ocir.io
#   OPS_SCAN_OCIR_AUTH         instance_principal (default) or resource_principal
registry_ocir() {
  local comp="${OPS_SCAN_OCIR_COMPARTMENT:-}" host="${OPS_SCAN_OCIR_HOST:-}" auth="${OPS_SCAN_OCIR_AUTH:-instance_principal}" ns
  [[ "$comp" =~ ^ocid1\.(compartment|tenancy)\.[a-z0-9._-]+$ ]] || { echo "OPS_SCAN_OCIR_COMPARTMENT not set or not an OCID" >&2; return 1; }
  [[ "$host" =~ ^[a-z0-9-]+\.ocir\.io$ ]] || { echo "OPS_SCAN_OCIR_HOST not set or not <region>.ocir.io: '$host'" >&2; return 1; }
  [[ "$auth" == instance_principal || "$auth" == resource_principal ]] || { echo "OPS_SCAN_OCIR_AUTH must be instance_principal or resource_principal" >&2; return 1; }
  ns=$(oci os ns get --auth "$auth" --query data --raw-output) || return 1
  [[ "$ns" =~ ^[a-z0-9]+$ ]] || { echo "unexpected object storage namespace '$ns'" >&2; return 1; }
  oci artifacts container image list --auth "$auth" --compartment-id "$comp" --compartment-id-in-subtree true \
    --all --output json > "$TMP/ocir-images.json" || return 1
  # per repository the newest tagged images; one line per digest
  jq -r --arg pre "$host/$ns" --argjson n "$REG_LATEST" '
    [.data.items[]? | select((.version // "") != "")]
    | group_by(."repository-name")[]
    | (group_by(.digest) | map(sort_by(.version) | .[0]) | sort_by(."time-created") | reverse | .[:$n][])
    | [("\($pre)/\(."repository-name")@\(.digest)"), ("\($pre)/\(."repository-name"):\(.version)")] | @tsv' \
    "$TMP/ocir-images.json" | while IFS=$'\t' read -r ref label; do
      reg_wanted "${ref%@*}" && reg_image ocir "$ref" "$label"
    done
  # short-lived registry token for the same principal; user name BEARER_TOKEN
  oci raw-request --auth "$auth" --http-method GET --target-uri "https://$host/20180419/docker/token" \
    | jq -r '.data.token // empty' | reg_auth "$host" BEARER_TOKEN
}
