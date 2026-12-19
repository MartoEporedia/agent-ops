//go:build linux

// ops-watch: deterministic checks every 15 minutes (root, systemd timer).
//
// No LLM here: these checks must work even when the agent is down or out of quota.
// Alerts go to the operator through ops-notify, once when a problem appears and once
// when it clears (state in /var/lib/ops/watch, same format as the Python version).
//
//	ops-watch              run all checks, send alerts
//	ops-watch --integrity  print integrity changes since the baseline (for `ops integrity`)
//	ops-watch --accept     accept the current state as the new baseline
package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MartoEporedia/agent-ops/internal/opsconf"
	"github.com/MartoEporedia/agent-ops/internal/safefile"
)

type watch struct {
	C                                  opsconf.Conf
	modules                            map[string]bool
	stateDir, knownKeys, notifyCmd     string
	diskPct, memMB, site5xx, flood     int
	dailyDir, dailyLate, clpDB, sqlite string
	accessGlobs, integrityGlobs        []string
	certSets                           []certSet
	now                                func() time.Time
}

const windowMin = 15

func newWatch(c opsconf.Conf) *watch {
	w := &watch{C: c, now: time.Now, modules: map[string]bool{}}
	for _, m := range c.Words("OPS_MODULES", "docker system security") {
		w.modules[m] = true
	}
	w.stateDir = c.Get("OPS_WATCH_STATE", "/var/lib/ops/watch")
	w.knownKeys = c.Get("OPS_KNOWN_SSH_KEYS", "/etc/ops/known-ssh-keys")
	w.notifyCmd = c.Get("OPS_NOTIFY", "/usr/local/sbin/ops-notify")
	w.diskPct, w.memMB = c.Int("OPS_WATCH_DISK_PCT", 85), c.Int("OPS_WATCH_MEM_MB", 400)
	w.site5xx, w.flood = c.Int("OPS_WATCH_5XX", 20), c.Int("OPS_WATCH_FLOOD", 3000)
	w.certSets = []certSet{{
		globs: c.Words("OPS_CERT_GLOBS", "/etc/letsencrypt/live/*/cert.pem"),
		days:  c.Int("OPS_WATCH_CERT_DAYS", 21),
		hint:  c.Get("OPS_WATCH_CERT_HINT", "the automatic renewal did not run"),
	}}
	w.accessGlobs = c.Words("OPS_NGINX_ACCESS_GLOBS", "/var/log/nginx/access.log")
	if w.modules["cloudpanel"] {
		// CloudPanel renews only in the last 7 days before expiry (RENEW_DAYS_BEFORE_EXPIRATION),
		// at 05:15 every night: a warning earlier than that is noise, not a failure.
		w.certSets = append(w.certSets, certSet{
			globs: c.Words("OPS_CLP_CERT_GLOBS", "/etc/nginx/ssl-certificates/*.crt"),
			days:  c.Int("OPS_WATCH_CLP_CERT_DAYS", 5),
			hint:  "CloudPanel did not renew it (see its notifications), clpctl lets-encrypt:install:certificate --domainName={name}",
		})
		w.accessGlobs = append(w.accessGlobs, "/home/*/logs/nginx/access.log")
		w.clpDB = c.Get("OPS_CLP_DB", "/home/clp/htdocs/app/data/db.sq3")
	}
	w.sqlite = c.Get("OPS_SQLITE", "sqlite3")
	w.dailyDir, w.dailyLate = c.Get("OPS_DAILY_DIR", ""), c.Get("OPS_DAILY_LATE_UTC", "09:30")
	w.integrityGlobs = append([]string{
		"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/*",
		"/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
		"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
		"/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*",
		"/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
		"/usr/local/sbin/*", "/usr/local/bin/*", "/usr/local/lib/agent-ops/**",
		"/etc/ops/ops.conf", "/etc/ops/accepted-risks.tsv",
		"/etc/claude-code/managed-settings.json", "/etc/codex/requirements.toml", "/etc/opencode/*",
		"/etc/nginx/nginx.conf", "/etc/nginx/sites-enabled/*",
		"/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/ld.so.preload",
	}, c.Words("OPS_WATCH_INTEGRITY_EXTRA", "")...)
	return w
}

type state struct {
	Integrity map[string]string `json:"integrity,omitempty"`
	Ports     []string          `json:"ports,omitempty"`
	Active    map[string]string `json:"active,omitempty"`
	LastRun   float64           `json:"last_run,omitempty"`
}

func (w *watch) load() *state {
	st := &state{}
	if b, err := os.ReadFile(w.stateDir + "/state.json"); err == nil {
		json.Unmarshal(b, st)
	}
	return st
}

func (w *watch) save(st *state) {
	os.MkdirAll(w.stateDir, 0o700)
	b, _ := json.MarshalIndent(st, "", " ")
	tmp := w.stateDir + "/state.json.tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, w.stateDir+"/state.json")
	}
}

func (w *watch) notify(text string) {
	cmd := exec.Command(w.notifyCmd)
	cmd.Stdin = strings.NewReader(text)
	cmd.Run()
}

func sh(name string, args ...string) string {
	b, _ := exec.Command(name, args...).Output()
	return string(b)
}

// ---------- integrity ----------

func (w *watch) hashes() map[string]string {
	out := map[string]string{}
	// regular files by content, symlinks by target (a new link in /usr/local/bin matters too),
	// hidden files included (a dotfile in cron.d or sudoers.d is worth noticing)
	add := func(p string) {
		st, err := os.Lstat(p)
		switch {
		case err != nil:
		case st.Mode()&os.ModeSymlink != 0:
			if t, err := os.Readlink(p); err == nil {
				out[p] = "link:" + t
			}
		case st.Mode().IsRegular():
			if b, err := os.ReadFile(p); err == nil {
				s := sha256.Sum256(b)
				out[p] = hex.EncodeToString(s[:])
			}
		}
	}
	for _, g := range w.integrityGlobs {
		if strings.HasSuffix(g, "/**") {
			filepath.WalkDir(strings.TrimSuffix(g, "/**"), func(p string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					add(p)
				}
				return nil
			})
			continue
		}
		m, _ := filepath.Glob(g)
		for _, p := range m {
			add(p)
		}
	}
	return out
}

func diff(base, now map[string]string) (added, removed, changed []string) {
	for p, h := range now {
		if b, ok := base[p]; !ok {
			added = append(added, p)
		} else if b != h {
			changed = append(changed, p)
		}
	}
	for p := range base {
		if _, ok := now[p]; !ok {
			removed = append(removed, p)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	return
}

// ---------- checks: each returns {key: message} of problems active NOW ----------

func (w *watch) containers() map[string]string {
	p := map[string]string{}
	for _, l := range strings.Split(sh("docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Status}}"), "\n") {
		f := append(strings.Split(l, "\t"), "", "")
		name, st, status := f[0], f[1], f[2]
		if name == "" || (st == "running" && !strings.Contains(status, "unhealthy")) {
			continue
		}
		if st == "created" || strings.HasSuffix(name, "-init") || strings.Contains(status, "Exited (0)") {
			continue // one-shot/init containers
		}
		p["container:"+name] = fmt.Sprintf("container %s: %s", name, status)
	}
	return p
}

func (w *watch) units() map[string]string {
	p := map[string]string{}
	for _, l := range strings.Split(sh("systemctl", "--failed", "--no-legend", "--plain"), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			p["unit:"+f[0]] = "failed systemd unit: " + f[0]
		}
	}
	return p
}

func (w *watch) resources() map[string]string {
	p := map[string]string{}
	lines := strings.Split(sh("df", "-P", "/", "/var/lib/docker"), "\n")
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		if pct, err := strconv.Atoi(strings.TrimSuffix(f[4], "%")); err == nil && pct >= w.diskPct {
			p["disk:"+f[5]] = fmt.Sprintf("disk %s at %d%%", f[5], pct)
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		if m := regexp.MustCompile(`MemAvailable:\s+(\d+)`).FindSubmatch(b); m != nil {
			kb, _ := strconv.Atoi(string(m[1]))
			if kb/1024 < w.memMB {
				p["mem"] = fmt.Sprintf("available memory %d MB", kb/1024)
			}
		}
	}
	return p
}

func publicPorts() []string {
	seen := map[string]bool{}
	proc := regexp.MustCompile(`\(\("([^"]+)"`)
	for _, l := range strings.Split(sh("ss", "-tulnpH"), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		addr := f[4]
		if strings.HasPrefix(addr, "127.") || strings.HasPrefix(addr, "[::1]") || strings.HasPrefix(addr, "::1") || strings.Contains(addr, "%lo") {
			continue
		}
		name := "?"
		if m := proc.FindStringSubmatch(l); m != nil {
			name = m[1]
		}
		seen[f[0]+" "+addr+" "+name] = true
	}
	var out []string
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (w *watch) sshLogins(since float64) []string {
	known := map[string]bool{}
	if b, err := os.ReadFile(w.knownKeys); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				known[l] = true
			}
		}
	}
	fpRe, port := regexp.MustCompile(`(SHA256:\S+)`), regexp.MustCompile(` port \d+`)
	var out []string
	for _, l := range strings.Split(sh("journalctl", "-u", "ssh", "-u", "sshd", "--since", fmt.Sprintf("@%d", int64(since)), "--no-pager", "-o", "short-iso"), "\n") {
		if !strings.Contains(l, "Accepted ") {
			continue
		}
		fp := fpRe.FindStringSubmatch(l)
		if strings.Contains(l, "Accepted password") || strings.Contains(l, "keyboard-interactive") || fp == nil || !known[fp[1]] {
			s := port.ReplaceAllString(l, "")
			if len(s) > 220 {
				s = s[len(s)-220:]
			}
			out = append(out, s)
		}
	}
	return out
}

var accessRe = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "[^"]*" (\d{3})`)

func siteOf(path string) string {
	if m := regexp.MustCompile(`^/home/([^/]+)/`).FindStringSubmatch(path); m != nil {
		return m[1]
	}
	if d := filepath.Base(filepath.Dir(path)); d != "" && d != "." {
		return d
	}
	return "default"
}

// web: 5xx per site and request floods per client over the last 15 minutes.
func (w *watch) web() map[string]string {
	cut := w.now().Add(-windowMin * time.Minute)
	s5, ips := map[string]int{}, map[string]int{}
	for _, f := range safefile.Globs(strings.Join(w.accessGlobs, " ")) {
		if st, err := os.Stat(f); err != nil || st.ModTime().Before(cut) {
			continue
		}
		site := siteOf(f)
		lines := safefile.TailLines(safefile.Open(f), 50000, 8<<20)
		for i := len(lines) - 1; i >= 0; i-- {
			m := accessRe.FindStringSubmatch(lines[i])
			if m == nil {
				continue
			}
			t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2]) // the log's own offset
			if err != nil {
				continue
			}
			if t.Before(cut) {
				break
			}
			ips[m[1]]++
			if m[3][0] == '5' {
				s5[site]++
			}
		}
	}
	p := map[string]string{}
	for s, n := range s5 {
		if n >= w.site5xx {
			p["5xx:"+s] = fmt.Sprintf("%d 5xx responses on %s in the last %d min", n, s, windowMin)
		}
	}
	for ip, n := range ips {
		if n >= w.flood {
			p["flood:"+ip] = fmt.Sprintf("%d requests from %s in %d min (scanner or DoS?)", n, ip, windowMin)
		}
	}
	return p
}

type certSet struct {
	globs []string
	days  int
	hint  string
}

// certs: certificates that expire within their set's threshold (parsed in Go, no openssl).
func (w *watch) certs() map[string]string {
	p := map[string]string{}
	for _, set := range w.certSets {
		for _, crt := range safefile.Globs(strings.Join(set.globs, " ")) {
			b, err := os.ReadFile(crt)
			if err != nil {
				continue
			}
			blk, _ := pem.Decode(b)
			if blk == nil {
				continue
			}
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				continue
			}
			days := int(c.NotAfter.Sub(w.now()).Hours() / 24)
			if days < set.days {
				name := strings.TrimSuffix(filepath.Base(crt), ".crt")
				if !strings.HasSuffix(crt, ".crt") {
					name = filepath.Base(filepath.Dir(crt))
				}
				p["cert:"+name] = fmt.Sprintf("certificate %s expires in %d days: ", name, days) + strings.ReplaceAll(set.hint, "{name}", name)
			}
		}
	}
	return p
}

// clpRenewFailed: Let's Encrypt renewals that CloudPanel logged as failed in the last 2 days.
// CloudPanel shows them only in its own notification panel, which nobody reads.
func (w *watch) clpRenewFailed() map[string]string {
	if w.clpDB == "" {
		return nil
	}
	if _, err := os.Stat(w.clpDB); err != nil {
		return nil
	}
	const prefix = "Let's Encrypt Certificate renew failed: "
	q := "SELECT created_at, replace(replace(subject,char(9),' '),char(10),' '), " +
		"replace(replace(substr(message,1,200),char(9),' '),char(10),' ') FROM notification " +
		"WHERE subject LIKE 'Let''s Encrypt Certificate renew failed:%' " +
		"AND created_at >= datetime('now','-2 days') ORDER BY id"
	out := sh(w.sqlite, "-readonly", "-batch", "-noheader", "-separator", "\t", w.clpDB, q)
	p := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.SplitN(line, "\t", 3)
		if len(f) < 3 || !strings.HasPrefix(f[1], prefix) {
			continue
		}
		domain := strings.TrimSuffix(strings.TrimPrefix(f[1], prefix), ".")
		p["clp-renew:"+domain] = fmt.Sprintf("CloudPanel failed to renew the certificate of %s (%s UTC): %s", domain, f[0], f[2])
	}
	return p
}

// daily: today's report must exist by OPS_DAILY_LATE_UTC (off, or never ran yet: silent).
func (w *watch) daily() map[string]string {
	if w.dailyDir == "" {
		return nil
	}
	if m, _ := filepath.Glob(w.dailyDir + "/*.summary.txt"); len(m) == 0 {
		return nil
	}
	now := w.now().UTC()
	late, err := time.Parse("15:04", w.dailyLate)
	if err != nil || now.Hour()*60+now.Minute() < late.Hour()*60+late.Minute() {
		return nil
	}
	day := now.Format("2006-01-02")
	if _, err := os.Stat(w.dailyDir + "/" + day + ".summary.txt"); err == nil {
		return nil
	}
	return map[string]string{"daily:" + day: fmt.Sprintf("today's daily report (%s) is missing: check ops-daily-report.service (journalctl -u ops-daily-report)", day)}
}

// ---------- main ----------

func (w *watch) run(args []string) {
	st := w.load()
	nowH := w.hashes()
	has := func(a string) bool {
		for _, x := range args {
			if x == a {
				return true
			}
		}
		return false
	}
	if has("--accept") {
		st.Integrity, st.Ports = nowH, publicPorts()
		w.save(st)
		fmt.Printf("baseline updated: %d files, %d public ports\n", len(nowH), len(st.Ports))
		return
	}
	if has("--integrity") {
		a, r, c := diff(st.Integrity, nowH)
		fmt.Println("files changed since the baseline (ops-watch --accept updates it):")
		for _, x := range []struct {
			tag string
			l   []string
		}{{"NEW", a}, {"REMOVED", r}, {"CHANGED", c}} {
			for _, p := range x.l {
				fmt.Printf("  %-8s %s\n", x.tag, p)
			}
		}
		if len(a)+len(r)+len(c) == 0 {
			fmt.Println("  none")
		}
		fmt.Println("\nlast alerts:")
		if b, err := os.ReadFile(w.stateDir + "/integrity.log"); err == nil {
			lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
			if len(lines) > 30 {
				lines = lines[len(lines)-30:]
			}
			fmt.Println(strings.Join(lines, "\n"))
		} else {
			fmt.Println("  none")
		}
		return
	}
	first := st.Integrity == nil
	var alerts []string

	checks := []func() map[string]string{w.units, w.resources, w.certs, w.clpRenewFailed, w.daily}
	if w.modules["docker"] {
		checks = append([]func() map[string]string{w.containers}, checks...)
	}
	if w.modules["nginx-logs"] {
		checks = append(checks, w.web)
	}
	active := map[string]string{}
	for _, fn := range checks {
		for k, v := range fn() {
			active[k] = v
		}
	}
	keys := func(m map[string]string) []string {
		var k []string
		for x := range m {
			k = append(k, x)
		}
		sort.Strings(k)
		return k
	}
	for _, k := range keys(active) {
		if _, ok := st.Active[k]; !ok {
			alerts = append(alerts, "WARNING: "+active[k])
		}
	}
	for _, k := range keys(st.Active) {
		if _, ok := active[k]; !ok && !strings.HasPrefix(k, "flood:") && !strings.HasPrefix(k, "daily:") {
			alerts = append(alerts, "resolved: "+st.Active[k])
		}
	}
	st.Active = active

	if !first {
		a, r, c := diff(st.Integrity, nowH)
		if len(a)+len(r)+len(c) > 0 {
			var lines []string
			for _, p := range a {
				lines = append(lines, "+ "+p)
			}
			for _, p := range r {
				lines = append(lines, "- "+p)
			}
			for _, p := range c {
				lines = append(lines, "~ "+p)
			}
			show := lines
			if len(show) > 30 {
				show = show[:30]
			}
			alerts = append(alerts, "system files changed:\n"+strings.Join(show, "\n"))
			if f, err := os.OpenFile(w.stateDir+"/integrity.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				fmt.Fprintf(f, "%s %s\n", w.now().UTC().Format("2006-01-02T15:04:05Z"), strings.Join(lines, " "))
				f.Close()
			}
		}
	}
	st.Integrity = nowH

	ports := publicPorts()
	if !first {
		old := map[string]bool{}
		for _, p := range st.Ports {
			old[p] = true
		}
		cur := map[string]bool{}
		var nw, gone []string
		for _, p := range ports {
			cur[p] = true
			if !old[p] {
				nw = append(nw, p)
			}
		}
		for _, p := range st.Ports {
			if !cur[p] {
				gone = append(gone, p)
			}
		}
		if len(nw) > 0 {
			alerts = append(alerts, "new public listening ports:\n"+strings.Join(nw, "\n"))
		}
		if len(gone) > 0 {
			alerts = append(alerts, "public ports closed:\n"+strings.Join(gone, "\n"))
		}
	}
	st.Ports = ports

	since := st.LastRun
	if since == 0 {
		since = float64(w.now().Add(-windowMin * time.Minute).Unix())
	}
	if logins := w.sshLogins(since); len(logins) > 0 {
		if len(logins) > 10 {
			logins = logins[:10]
		}
		alerts = append(alerts, "SSH login with an unknown key or a password:\n"+strings.Join(logins, "\n"))
	}
	st.LastRun = float64(w.now().UnixNano()) / 1e9

	w.save(st)
	if first {
		msg := fmt.Sprintf("ops-watch active: %d files watched, %d public ports, %d problems already present", len(nowH), len(ports), len(active))
		for _, k := range keys(active) {
			msg += "\n- " + active[k]
		}
		w.notify(msg)
	} else if len(alerts) > 0 {
		w.notify(strings.Join(alerts, "\n\n"))
	}
}

func main() {
	path := "/etc/ops/ops.conf"
	if p := os.Getenv("OPS_CONF"); p != "" && os.Getenv("SUDO_USER") == "" {
		path = p
	}
	newWatch(opsconf.Load(path)).run(os.Args[1:])
}
