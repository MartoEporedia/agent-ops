package modules

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	. "github.com/MartoEporedia/agent-ops/internal/ops"
	"github.com/MartoEporedia/agent-ops/internal/redact"
	"github.com/MartoEporedia/agent-ops/internal/safefile"
)

// Secrets: env files kept in a secret store, through ops-secrets. Values never printed.
func Secrets(o *Ops) {
	helper := o.Conf.Get("OPS_SECRETS", "/usr/local/lib/agent-ops/bin/ops-secrets")
	run := func(args ...string) error { return o.Run(helper, args...) }
	o.Register(Command{Name: "env-check", Class: Read, Args: None, Help: "secret store vs disk, for every env", Run: func(o *Ops, _ []string) error { return run("check") }})
	o.Register(Command{Name: "env-keys", Class: Read, Args: Req, Help: "<env>: variable names (never values)", Run: func(o *Ops, a []string) error {
		if err := Env(a[0]); err != nil {
			return err
		}
		return run("keys", "--", a[0])
	}})
	o.Register(Command{Name: "env-diff", Class: Read, Args: Req, Help: "<env> <container>: variables that differ from the container (hashes)", Run: func(o *Ops, a []string) error {
		if err := Env(a[0]); err != nil {
			return err
		}
		if err := o.Container(Arg(a, 1, "")); err != nil {
			return err
		}
		return run("runtime-diff", "--", a[0], a[1])
	}})
	o.Register(Command{Name: "env-set", Class: Change, Args: Req, Help: "<env> KEY (value on stdin): write to the store, regenerate files", Run: func(o *Ops, a []string) error {
		if len(a) != 2 {
			return Bad()
		}
		if err := Env(a[0]); err != nil {
			return err
		}
		if err := Key(a[1]); err != nil {
			return err
		}
		if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			return Fail(2, "the value must come from stdin")
		}
		o.Audit("env-set " + a[0] + " " + a[1])
		cmd := exec.Command(helper, "set", "--", a[0], a[1])
		cmd.Stdin, cmd.Stdout, cmd.Stderr = o.In, o.Out, o.Err
		return cmd.Run()
	}})
	o.Register(Command{Name: "env-set-from", Class: Change, Args: Req, Help: "<env> KEY <container>: copy the value the container runs with", Run: func(o *Ops, a []string) error {
		if len(a) != 3 {
			return Bad()
		}
		if err := Env(a[0]); err != nil {
			return err
		}
		if err := Key(a[1]); err != nil {
			return err
		}
		if err := o.Container(a[2]); err != nil {
			return err
		}
		o.Audit("env-set-from " + strings.Join(a, " "))
		return run("set", "--from-container", a[2], "--", a[0], a[1])
	}})
	o.Register(Command{Name: "env-unset", Class: Change, Args: Req, Help: "<env> KEY", Run: func(o *Ops, a []string) error {
		if len(a) != 2 {
			return Bad()
		}
		if err := Env(a[0]); err != nil {
			return err
		}
		if err := Key(a[1]); err != nil {
			return err
		}
		o.Audit("env-unset " + a[0] + " " + a[1])
		return run("unset", "--", a[0], a[1])
	}})
}

// CloudPanel: per-site nginx logs under /home/<site>/logs/nginx, certificates in
// /etc/nginx/ssl-certificates. Adds those paths to the globs the other modules use.
func CloudPanel(o *Ops) {
	o.Conf["OPS_CERT_GLOBS"] = o.Conf.Get("OPS_CERT_GLOBS", "/etc/letsencrypt/live/*/cert.pem") + " /etc/nginx/ssl-certificates/*.crt"
	o.Conf["OPS_NGINX_ERROR_GLOBS"] = o.Conf.Get("OPS_NGINX_ERROR_GLOBS", "/var/log/nginx/error.log") + " /home/*/logs/nginx/error.log"
	o.Conf["OPS_NGINX_ACCESS_GLOBS"] = o.Conf.Get("OPS_NGINX_ACCESS_GLOBS", "/var/log/nginx/access.log") + " /home/*/logs/nginx/access.log"
}

func siteOf(path string) string {
	if m := regexp.MustCompile(`^/home/([^/]+)/`).FindStringSubmatch(path); m != nil {
		return m[1]
	}
	return "default"
}

// NginxLogs: nginx config test/reload and summaries of the access/error logs.
func NginxLogs(o *Ops) {
	o.Register(Command{Name: "nginx-test", Class: Read, Args: None, Help: "nginx -t", Run: func(o *Ops, _ []string) error {
		out, err := Output(true, "nginx", "-t")
		fmt.Fprint(o.Out, out)
		return err
	}})
	o.Register(Command{Name: "nginx-errors", Class: Read, Args: Opt, Help: "[1h]: newest nginx error lines, redacted", Run: func(o *Ops, a []string) error {
		s := Arg(a, 0, "1h")
		if err := Since(s); err != nil {
			return err
		}
		cut := time.Now().Add(-time.Duration(Minutes(s)) * time.Minute)
		for _, f := range safefile.Globs(o.Conf.Get("OPS_NGINX_ERROR_GLOBS", "/var/log/nginx/error.log")) {
			if st, err := os.Stat(f); err != nil || st.ModTime().Before(cut) {
				continue
			}
			lines := safefile.TailLines(safefile.Open(f), 40, 1<<20)
			if lines == nil {
				continue
			}
			fmt.Fprintln(o.Out, "== "+siteOf(f))
			for _, l := range lines {
				fmt.Fprintln(o.Out, redact.Line(l))
			}
		}
		return nil
	}})
	o.Register(Command{Name: "web", Class: Read, Args: Opt, Help: "[1h]: requests per site, top 4xx/5xx, top clients", Run: web})
	o.Register(Command{Name: "nginx-reload", Class: Change, Args: None, Help: "nginx -t, then reload", Run: func(o *Ops, _ []string) error {
		if err := o.Run("nginx", "-t"); err != nil {
			return err
		}
		o.Audit("nginx-reload")
		if err := o.Run("systemctl", "reload", "nginx"); err != nil {
			return err
		}
		fmt.Fprintln(o.Out, "nginx reloaded")
		return nil
	}})
}

var accessLine = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})`)

func web(o *Ops, a []string) error {
	s := Arg(a, 0, "1h")
	if err := Since(s); err != nil {
		return err
	}
	cut := time.Now().Add(-time.Duration(Minutes(s)) * time.Minute)
	type sc struct{ site, class string }
	type bad struct{ site, code, path string }
	codes, bads, ips := map[sc]int{}, map[bad]int{}, map[string]int{}
	any := false
	for _, f := range safefile.Globs(o.Conf.Get("OPS_NGINX_ACCESS_GLOBS", "/var/log/nginx/access.log")) {
		if st, err := os.Stat(f); err != nil || st.ModTime().Before(cut) {
			continue
		}
		any = true
		site := siteOf(f)
		for _, l := range safefile.TailLines(safefile.Open(f), 200000, 64<<20) {
			m := accessLine.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
			if err != nil || t.Before(cut) {
				continue
			}
			path := strings.SplitN(m[4], "?", 2)[0]
			if len(path) > 80 {
				path = path[:80]
			}
			codes[sc{site, m[5][:1] + "xx"}]++
			if m[5][0] == '4' || m[5][0] == '5' {
				bads[bad{site, m[5], path}]++
			}
			ips[m[1]]++
		}
	}
	if !any {
		fmt.Fprintln(o.Out, "no requests")
		return nil
	}
	fmt.Fprintln(o.Out, "requests per site and class:")
	var ks []sc
	for k := range codes {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].site+ks[i].class < ks[j].site+ks[j].class })
	for _, k := range ks {
		fmt.Fprintf(o.Out, "  %7d %s %s\n", codes[k], k.site, k.class)
	}
	fmt.Fprintln(o.Out, "top 4xx/5xx:")
	var bs []bad
	for k := range bads {
		bs = append(bs, k)
	}
	sort.Slice(bs, func(i, j int) bool { return bads[bs[i]] > bads[bs[j]] })
	for i := 0; i < len(bs) && i < 25; i++ {
		fmt.Fprintf(o.Out, "  %7d %s %s %s\n", bads[bs[i]], bs[i].site, bs[i].code, bs[i].path)
	}
	fmt.Fprintln(o.Out, "most active clients (IPs: to recognise attacks, do not store them in files):")
	printTopIndent(o, ips, 10)
	return nil
}

func printTopIndent(o *Ops, counts map[string]int, n int) {
	var k []string
	for x := range counts {
		k = append(k, x)
	}
	sort.Slice(k, func(i, j int) bool {
		return counts[k[i]] > counts[k[j]] || (counts[k[i]] == counts[k[j]] && k[i] < k[j])
	})
	for i := 0; i < len(k) && i < n; i++ {
		fmt.Fprintf(o.Out, "  %7d %s\n", counts[k[i]], k[i])
	}
}

// HTTPRoutes: normalized API routes with status counts from one container's access log.
func HTTPRoutes(o *Ops) {
	o.Register(Command{Name: "routes", Class: Read, Args: Opt, Help: "[24h]: API routes of OPS_ROUTES_CONTAINER with HTTP codes", Run: func(o *Ops, a []string) error {
		s := Arg(a, 0, "24h")
		if err := Since(s); err != nil {
			return err
		}
		c := o.Conf.Get("OPS_ROUTES_CONTAINER", "")
		if c == "" {
			return Fail(2, "OPS_ROUTES_CONTAINER not set in ops.conf")
		}
		if err := o.Container(c); err != nil {
			return err
		}
		out, _ := Output(true, "docker", "logs", "--since", s, c)
		re := regexp.MustCompile(`"(GET|POST|PUT|PATCH|DELETE|HEAD) [^ "?]+[^"]*" [0-9]{3}`)
		norm := []struct {
			re   *regexp.Regexp
			repl string
		}{
			{regexp.MustCompile(`\?[^ ]*`), ""},
			{regexp.MustCompile(` HTTP/[0-9.]+`), ""},
			{regexp.MustCompile(`/[0-9]+(/|"|$)`), "/{id}$1"},
			{regexp.MustCompile(`/[0-9a-fA-F-]{20,}`), "/{uuid}"},
			{regexp.MustCompile(`"`), ""},
		}
		counts := map[string]int{}
		for _, m := range re.FindAllString(out, -1) {
			for _, n := range norm {
				m = n.re.ReplaceAllString(m, n.repl)
			}
			counts[m]++
		}
		var k []string
		for x := range counts {
			k = append(k, x)
		}
		sort.Slice(k, func(i, j int) bool {
			return counts[k[i]] > counts[k[j]] || (counts[k[i]] == counts[k[j]] && k[i] < k[j])
		})
		for i := 0; i < len(k) && i < 200; i++ {
			fmt.Fprintf(o.Out, "%7d %s\n", counts[k[i]], k[i])
		}
		return nil
	}})
}

// WordPress: versions and pending updates found by ops-scan.
func WordPress(o *Ops) {
	o.Register(Command{Name: "wp", Class: Read, Args: None, Help: "WordPress core/plugins/themes and pending updates", Run: func(o *Ops, _ []string) error {
		return catOr(o, o.Reports+"/wp.txt", "no scan yet")
	}})
}

// LogScan: results of ops-logscan (pseudonymized); `ops ban` is resolved by root.
func LogScan(o *Ops) {
	logscan := "/usr/local/sbin/ops-logscan"
	jail := o.Conf.Get("OPS_BAN_JAIL", "agent-ops")
	o.Register(Command{Name: "incidents", Class: Read, Args: Opt, Help: "[kind]: security incidents found in the logs (pseudonymized)", Run: func(o *Ops, a []string) error {
		k := Arg(a, 0, "")
		if k != "" && !regexp.MustCompile(`^[a-z0-9:-]{1,40}$`).MatchString(k) {
			return Bad()
		}
		b, err := os.ReadFile(o.Reports + "/logscan/incidents.json")
		if err != nil || len(b) == 0 {
			fmt.Fprintln(o.Out, "no log scan yet (ops-logscan runs hourly)")
			return nil
		}
		var d struct {
			WindowHours int    `json:"window_hours"`
			Generated   string `json:"generated"`
			Incidents   []struct {
				Kind, Severity, Where, Client, Detail, First, Last string
				Count                                              int
			} `json:"incidents"`
		}
		if json.Unmarshal(b, &d) != nil {
			return Fail(1, "incidents.json unreadable")
		}
		fmt.Fprintf(o.Out, "window: %dh, generated %s\n", d.WindowHours, d.Generated)
		n := 0
		for _, i := range d.Incidents {
			if k != "" && !strings.HasPrefix(i.Kind, k) {
				continue
			}
			if n++; n > 299 {
				break
			}
			fmt.Fprintf(o.Out, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", i.Severity, i.Kind, i.Where, i.Client, i.Count, i.First, i.Last, i.Detail)
		}
		return nil
	}})
	o.Register(Command{Name: "paths", Class: Read, Args: Opt, Help: "[N]: most used real routes, normalized (for e2e/smoke tests)", Run: func(o *Ops, a []string) error {
		n := Arg(a, 0, "100")
		if !regexp.MustCompile(`^[0-9]{1,4}$`).MatchString(n) {
			return Bad()
		}
		var lim int
		fmt.Sscan(n, &lim)
		return headFile(o, o.Reports+"/logscan/paths.tsv", lim+1)
	}})
	o.Register(Command{Name: "scanners", Class: Read, Args: None, Help: "paths hit by scanners and attacks", Run: func(o *Ops, _ []string) error {
		return headFile(o, o.Reports+"/logscan/scanners.tsv", 101)
	}})
	o.Register(Command{Name: "ban", Class: Change, Args: Req, Help: "<pseudonym>: ban that client in fail2ban", Run: func(o *Ops, a []string) error {
		p := a[0]
		if !regexp.MustCompile(`^c-[0-9a-f]{10}$`).MatchString(p) {
			return Fail(2, "usage: ops ban c-<10 hex> (a client pseudonym from ops incidents)")
		}
		// refuses SSH-login clients, addresses without trusted evidence, non-public
		// addresses and fail2ban ignoreip
		cmd := exec.Command(logscan, "--resolve-for-ban", p)
		cmd.Stderr = o.Err
		out, err := cmd.Output()
		if err != nil {
			return err
		}
		ip := strings.TrimSpace(string(out))
		if !regexp.MustCompile(`^[0-9a-fA-F.:]{3,45}$`).MatchString(ip) {
			return Fail(2, "the pseudonym does not resolve to an address")
		}
		o.Audit("ban " + p + " (jail " + jail + ")") // the real address stays out of the audit the agent reads
		if err := exec.Command("fail2ban-client", "set", jail, "banip", ip).Run(); err != nil {
			return err
		}
		fmt.Fprintf(o.Out, "banned %s in %s\n", p, jail)
		return nil
	}})
}

func headFile(o *Ops, path string, n int) error {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(o.Out, "no log scan yet")
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for i := 0; i < n && sc.Scan(); i++ {
		fmt.Fprintln(o.Out, sc.Text())
	}
	return nil
}

// All registers every module under its OPS_MODULES name.
func All(o *Ops) {
	o.Module("docker", Docker)
	o.Module("system", System)
	o.Module("security", Security)
	o.Module("secrets", Secrets)
	o.Module("nginx-logs", NginxLogs)
	o.Module("cloudpanel", CloudPanel)
	o.Module("http-routes", HTTPRoutes)
	o.Module("wordpress", WordPress)
	o.Module("logscan", LogScan)
}
