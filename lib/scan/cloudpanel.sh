# shellcheck shell=bash
# ops-scan hook for CloudPanel hosts: versions Trivy does not see.
{
  echo "cloudpanel: $(dpkg-query -W -f='${Version}' cloudpanel 2>/dev/null)"
  echo "percona: $(dpkg-query -W -f='${Version}' percona-server-server 2>/dev/null)"
  for v in /etc/php/*/; do v=$(basename "$v"); printf 'php %s: fpm %s\n' "$v" "$(systemctl is-active "php$v-fpm" 2>/dev/null)"; done
} >> "$OUT/inventory.txt"
