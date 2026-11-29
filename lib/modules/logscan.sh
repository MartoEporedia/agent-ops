# shellcheck shell=bash
# Module logscan (optional): results of ops-logscan — deterministic log analysis with
# pseudonymized clients. The agent never sees raw logs or real client addresses;
# `ops ban <pseudonym>` is resolved by root.

OPS_LOGSCAN=/usr/local/sbin/ops-logscan
OPS_BAN_JAIL="${OPS_BAN_JAIL:-agent-ops}"

ops_incidents() {  # [kind-filter]: aggregated security incidents of the last window
  local f="$OPS_REPORTS/logscan/incidents.json" k="${1:-}"
  [[ -z "$k" || "$k" =~ ^[a-z0-9:-]{1,40}$ ]] || need false
  [[ -s $f ]] || { echo "no log scan yet (ops-logscan runs hourly)"; return 0; }
  jq -r --arg k "$k" '"window: \(.window_hours)h, generated \(.generated)",
    (.incidents[] | select($k == "" or (.kind | startswith($k)))
     | [.severity, .kind, .where, .client, .count, .first, .last, .detail] | @tsv)' "$f" | head -300
}
ops_paths() {  # [N]: real routes by traffic, scanner noise excluded (for e2e/smoke tests)
  local n="${1:-100}"; [[ "$n" =~ ^[0-9]{1,4}$ ]] || need false
  head -n $((n + 1)) "$OPS_REPORTS/logscan/paths.tsv" 2>/dev/null || echo "no log scan yet"
}
ops_scanners() { head -n 101 "$OPS_REPORTS/logscan/scanners.tsv" 2>/dev/null || echo "no log scan yet"; }
ops_ban() {  # <pseudonym>: ban the real client behind it in fail2ban (jail OPS_BAN_JAIL)
  local p="${1:-}" ip
  [[ "$p" =~ ^c-[0-9a-f]{10}$ ]] || { echo "usage: ops ban c-<10 hex> (a client pseudonym from ops incidents)" >&2; exit 2; }
  # refuses SSH-login clients, addresses seen only in logs a site user can write, non-public
  # addresses and fail2ban ignoreip
  ip=$("$OPS_LOGSCAN" --resolve-for-ban "$p") || exit $?
  [[ "$ip" =~ ^[0-9a-fA-F.:]{3,45}$ ]] || { echo "the pseudonym does not resolve to an address" >&2; exit 2; }
  audit "ban $p (jail $OPS_BAN_JAIL)"   # the real address stays out of the audit the agent reads
  fail2ban-client set "$OPS_BAN_JAIL" banip "$ip" >/dev/null && echo "banned $p in $OPS_BAN_JAIL"
}

cmd incidents read   opt ops_incidents "[kind]: security incidents found in the logs (pseudonymized)"
cmd paths     read   opt ops_paths     "[N]: most used real routes, normalized (for e2e/smoke tests)"
cmd scanners  read   none ops_scanners "paths hit by scanners and attacks"
cmd ban       change req ops_ban       "<pseudonym>: ban that client in fail2ban"
