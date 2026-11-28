# shellcheck shell=bash
# ops-scan hook: WordPress versions and pending updates, wp-cli as the site owner
# (never root). Site owners control plugin/theme metadata, so only rows shaped like
# name,status,version,update_version reach the agent.
wpclean() { grep -E '^[a-z0-9._-]{1,64},[a-z-]{1,20},[0-9A-Za-z.+-]{0,32},[0-9A-Za-z.+-]{0,32}$'; }
: > "$OUT/wp.txt"
while read -r cfg; do
  dir=$(dirname "$cfg"); owner=$(stat -c %U "$dir"); site=$(basename "$dir"); core=""; upd=""
  {
    echo "== ${site//[^a-zA-Z0-9._-]/}"
    core=$(sudo -u "$owner" wp --path="$dir" core version 2>/dev/null | head -1 | grep -oE '^[0-9][0-9A-Za-z.+-]{0,31}$')
    upd=$(sudo -u "$owner" wp --path="$dir" core check-update --field=version 2>/dev/null | grep -oE '^[0-9][0-9A-Za-z.+-]{0,31}$' | head -3 | tr '\n' ' ')
    echo "core: ${core:-?} (update: ${upd:-none})"
    sudo -u "$owner" wp --path="$dir" plugin list --fields=name,status,version,update_version --format=csv 2>/dev/null | tail -n +2 | wpclean | sed 's/^/plugin: /'
    sudo -u "$owner" wp --path="$dir" theme list --fields=name,status,version,update_version --format=csv 2>/dev/null | tail -n +2 | wpclean | sed 's/^/theme: /'
  } >> "$OUT/wp.txt"
done < <(find /home -maxdepth 4 -name wp-config.php 2>/dev/null)
