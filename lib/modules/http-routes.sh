# shellcheck shell=bash
# Module http-routes: normalized API routes with status counts from the access log
# of one container (OPS_ROUTES_CONTAINER), no IPs, no query strings.

ops_routes() {
  local s="${1:-24h}"; need since_ok "$s"
  [[ -n "$OPS_ROUTES_CONTAINER" ]] || { echo "OPS_ROUTES_CONTAINER not set in ops.conf" >&2; exit 2; }
  need container_ok "$OPS_ROUTES_CONTAINER"
  docker logs --since "$s" "$OPS_ROUTES_CONTAINER" 2>&1 \
    | grep -oE '"(GET|POST|PUT|PATCH|DELETE|HEAD) [^ "?]+[^"]*" [0-9]{3}' \
    | sed -E 's/\?[^ ]*//; s# HTTP/[0-9.]+##; s#/[0-9]+(/|"|$)#/{id}\1#g; s#/[0-9a-fA-F-]{20,}#/{uuid}#g; s/^"//; s/"//' \
    | sort | uniq -c | sort -rn | head -200 || true
}

cmd routes read opt ops_routes "[24h]: API routes of OPS_ROUTES_CONTAINER with HTTP codes"
