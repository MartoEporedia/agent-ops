# shellcheck shell=bash
# Module system: systemd units, SSH, users, ports, integrity, packages, certificates, audit, notify.

ops_journal() {
  local u="${1:-}" s="${2:-1h}"; need unit_ok "$u"; need since_ok "$s"
  journalctl -u "$u" --since "-$s" --no-pager -o short-iso | redact | tail -300
}
ops_unit() {
  local u="${1:-}"; need unit_ok "$u"
  systemctl status "$u" --no-pager -n 20 | redact || true
}
ops_unit_restart() {
  local u="${1:-}"; need unit_ok "$u"
  [[ "$u" == nginx* ]] && { nginx -t || exit 1; }
  audit "unit-restart $u"; systemctl restart "$u"; systemctl is-active "$u"
}
ops_auth() {  # SSH: successful logins (always relevant), failures by source, sudo
  local s="${1:-24h}"; need since_ok "$s"
  local since="-$s"
  echo "successful logins:"
  journalctl -u ssh -u sshd --since "$since" --no-pager -o short-iso | grep -E 'Accepted ' | sed -E 's/port [0-9]+ //' | tail -50 || true
  echo; echo "failed attempts by IP (top 15):"
  journalctl -u ssh -u sshd --since "$since" --no-pager | grep -oE '(Invalid user \S+|Failed \S+ for( invalid user)? \S+) from [0-9a-f.:]+' \
    | awk '{print $NF}' | sort | uniq -c | sort -rn | head -15 || true
  echo; echo "sudo (excluding $OPS_AGENT_USER → ops):"
  journalctl _COMM=sudo --since "$since" --no-pager -o short-iso \
    | grep -v "$OPS_AGENT_USER.*COMMAND=/usr/local/sbin/ops" | grep 'COMMAND=' | tail -30 || true
}
ops_bans() { fail2ban-client status sshd 2>&1 || true; }
ops_ports() {  # listening sockets with owning process; firewall
  ss -tulnpH | awk '{print $1, $5, $7}' | sed -E 's/users:\(\("([^"]+)".*/\1/' | sort -u
  echo; { ufw status 2>/dev/null || nft list ruleset 2>/dev/null; } | head -40 || true
}
ops_users() {  # login-capable accounts, sudo rules, authorized keys (fingerprints only)
  getent passwd | awk -F: '$7 !~ /(nologin|false)$/ {print $1, $3, $6, $7}'
  echo; echo "sudoers.d:"; for f in /etc/sudoers.d/*; do echo "-- $f"; grep -vE '^\s*(#|$)' "$f" || true; done
  echo; echo "authorized_keys:"
  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [[ -f "$f" ]] && ssh-keygen -lf "$f" 2>/dev/null | sed "s#^#$f #" || true
  done
}
ops_integrity() { /usr/local/sbin/ops-watch --integrity; }
ops_upgradable() { apt list --upgradable 2>/dev/null | tail -n +2; }
ops_security_upgrade() { audit "security-upgrade"; unattended-upgrade -v; }
ops_certs() {
  local f
  while read -r f; do
    printf '%s\t%s\n' "$f" "$(openssl x509 -enddate -noout -in "$f" | cut -d= -f2)"
  done < <(globs "$OPS_CERT_GLOBS")
}
ops_actions() { tail -50 "$OPS_LOG" 2>/dev/null || echo "no actions recorded"; }
ops_notify() { head -c 3800 | "$OPS_NOTIFY"; }

cmd journal          read   req  ops_journal          "<unit> [1h]: systemd log (units in OPS_UNITS)"
cmd unit             read   req  ops_unit             "<unit>: systemd status"
cmd auth             read   opt  ops_auth             "[24h]: SSH logins, failures, sudo"
cmd bans             read   none ops_bans             "fail2ban sshd jail"
cmd ports            read   none ops_ports            "listening sockets and firewall"
cmd users            read   none ops_users            "accounts, sudoers, SSH key fingerprints"
cmd integrity        read   none ops_integrity        "system files changed since the ops-watch baseline"
cmd upgradable       read   none ops_upgradable       "pending apt upgrades"
cmd certs            read   none ops_certs            "certificate expiry dates (OPS_CERT_GLOBS)"
cmd actions          read   none ops_actions          "last changes made through ops"
cmd notify           read   none ops_notify           "send stdin to the operator (ops-notify)"
cmd unit-restart     change req  ops_unit_restart     "<unit>"
cmd security-upgrade change none ops_security_upgrade "security updates only (unattended-upgrade)"
