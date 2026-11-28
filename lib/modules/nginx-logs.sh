# shellcheck shell=bash
# Module nginx-logs: nginx config test/reload and summaries of the access/error logs
# matched by OPS_NGINX_ACCESS_GLOBS / OPS_NGINX_ERROR_GLOBS (space-separated globs).

site_of() { sed -E 's#^/home/([^/]+)/.*#\1#; s#^/var/log/nginx/.*#default#'; }

ops_nginx_test() { nginx -t 2>&1; }
ops_nginx_reload() { nginx -t && { audit "nginx-reload"; systemctl reload nginx; echo "nginx reloaded"; }; }
ops_nginx_errors() {  # newest lines of every error log touched in the window, redacted
  local s="${1:-1h}" f; need since_ok "$s"
  while read -r f; do
    [[ -n $(find "$f" -mmin -"$(mins "$s")" 2>/dev/null) ]] || continue
    echo "== $(site_of <<<"$f")"; with_file "$f" tail -n 40 | redact
  done < <(globs "$OPS_NGINX_ERROR_GLOBS")
}
ops_web() {  # traffic of the last N hours: codes per site, top 4xx/5xx paths, top clients
  local s="${1:-1h}" m f files=(); need since_ok "$s"; m=$(mins "$s")
  while read -r f; do [[ -n $(find "$f" -mmin -"$m" 2>/dev/null) ]] && files+=("$f"); done < <(globs "$OPS_NGINX_ACCESS_GLOBS")
  [[ ${#files[@]} -gt 0 ]] || { echo "no requests"; return 0; }
  for f in "${files[@]}"; do with_file "$f" tail -n 200000 | awk -v site="$(site_of <<<"$f")" '{print site" "$0}'; done \
    | python3 -c '
import sys, re, time, collections
cut = int(sys.argv[1]); codes = collections.Counter(); bad = collections.Counter(); ips = collections.Counter()
rx = re.compile(r"^(\S+) (\S+) \S+ \S+ \[([^\]]+)\] \"(\S+) (\S+)[^\"]*\" (\d{3})")
for l in sys.stdin:
    m = rx.match(l)
    if not m: continue
    site, ip, ts, meth, path, st = m.groups()
    try: t = int(time.mktime(time.strptime(ts.split()[0], "%d/%b/%Y:%H:%M:%S")))
    except ValueError: continue
    if t < cut: continue
    path = path.split("?")[0][:80]
    codes[(site, st[0] + "xx")] += 1
    if st[0] in "45": bad[(site, st, path)] += 1
    ips[ip] += 1
print("requests per site and class:"); [print(f"  {n:7} {s} {c}") for (s, c), n in sorted(codes.items())]
print("top 4xx/5xx:"); [print(f"  {n:7} {s} {c} {p}") for (s, c, p), n in bad.most_common(25)]
print("most active clients (IPs: to recognise attacks, do not store them in files):")
[print(f"  {n:7} {ip}") for ip, n in ips.most_common(10)]
' "$(date -d "-$m min" +%s)"
}

cmd nginx-test   read   none ops_nginx_test   "nginx -t"
cmd nginx-errors read   opt  ops_nginx_errors "[1h]: newest nginx error lines, redacted"
cmd web          read   opt  ops_web          "[1h]: requests per site, top 4xx/5xx, top clients"
cmd nginx-reload change none ops_nginx_reload "nginx -t, then reload"
