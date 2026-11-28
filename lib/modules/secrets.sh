# shellcheck shell=bash
# Module secrets: env files stored in a cloud secret store (the source of truth)
# and materialized on disk. Values are never printed. Backend and manifest are
# configured in /etc/ops/secrets.conf and /etc/ops/envs.conf (see ops-secrets).

ops_env_check() { "$OPS_SECRETS" check; }
ops_env_keys()  { "$OPS_SECRETS" keys "${1:-}"; }
ops_env_diff()  { local c="${2:-}"; need container_ok "$c"; "$OPS_SECRETS" runtime-diff "${1:-}" "$c"; }
ops_env_set() {  # value from stdin, never from argv
  [[ -t 0 ]] && { echo "the value must come from stdin" >&2; exit 2; }
  audit "env-set ${1:-} ${2:-}"; "$OPS_SECRETS" set "${1:-}" "${2:-}"
}
ops_env_set_from() {
  local c="${3:-}"; need container_ok "$c"
  audit "env-set-from ${1:-} ${2:-} $c"; "$OPS_SECRETS" set "${1:-}" "${2:-}" --from-container "$c" </dev/null
}
ops_env_unset() { audit "env-unset ${1:-} ${2:-}"; "$OPS_SECRETS" unset "${1:-}" "${2:-}"; }

cmd env-check    read   none ops_env_check    "secret store vs disk, for every env"
cmd env-keys     read   req  ops_env_keys     "<env>: variable names (never values)"
cmd env-diff     read   req  ops_env_diff     "<env> <container>: variables that differ from the container (hashes)"
cmd env-set      change req  ops_env_set      "<env> KEY (value on stdin): write to the store, regenerate files"
cmd env-set-from change req  ops_env_set_from "<env> KEY <container>: copy the value the container runs with"
cmd env-unset    change req  ops_env_unset    "<env> KEY"
