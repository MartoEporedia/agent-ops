# shellcheck shell=bash
# Module wordpress: versions and pending updates found by ops-scan (wp-cli as the
# site user, never root). See lib/scan/wordpress.sh.

ops_wp() { cat "$OPS_REPORTS/wp.txt" 2>/dev/null || echo "no scan yet"; }

cmd wp read none ops_wp "WordPress core/plugins/themes and pending updates"
