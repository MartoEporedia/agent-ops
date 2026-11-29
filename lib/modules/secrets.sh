# shellcheck shell=bash
# Module secrets: env files stored in a cloud secret store (the source of truth)
# and materialized on disk. Values are never printed. Backend and manifest are
# configured in /etc/ops/secrets.conf and /etc/ops/envs.conf (see ops-secrets).

ops_env_check() { "$OPS_SECRETS" check; }
# Names are validated here too; ops-secrets also accepts only envs listed in envs.conf.
ops_env_keys()  { need env_ok "${1:-}"; "$OPS_SECRETS" keys -- "$1"; }
ops_env_diff()  { need env_ok "${1:-}"; need container_ok "${2:-}"; "$OPS_SECRETS" runtime-diff -- "$1" "$2"; }
ops_env_set() {  # value from stdin, never from argv
  need env_ok "${1:-}"; need key_ok "${2:-}"; [[ $# -eq 2 ]] || need false
  [[ -t 0 ]] && { echo "the value must come from stdin" >&2; exit 2; }
  audit "env-set $1 $2"; "$OPS_SECRETS" set -- "$1" "$2"
}
ops_env_set_from() {
  need env_ok "${1:-}"; need key_ok "${2:-}"; need container_ok "${3:-}"; [[ $# -eq 3 ]] || need false
  audit "env-set-from $1 $2 $3"; "$OPS_SECRETS" set --from-container "$3" -- "$1" "$2" </dev/null
}
ops_env_unset() {
  need env_ok "${1:-}"; need key_ok "${2:-}"; [[ $# -eq 2 ]] || need false
  audit "env-unset $1 $2"; "$OPS_SECRETS" unset -- "$1" "$2"
}

cmd env-check    read   none ops_env_check    "secret store vs disk, for every env"
cmd env-keys     read   req  ops_env_keys     "<env>: variable names (never values)"
cmd env-diff     read   req  ops_env_diff     "<env> <container>: variables that differ from the container (hashes)"
cmd env-set      change req  ops_env_set      "<env> KEY (value on stdin): write to the store, regenerate files"
cmd env-set-from change req  ops_env_set_from "<env> KEY <container>: copy the value the container runs with"
cmd env-unset    change req  ops_env_unset    "<env> KEY"
