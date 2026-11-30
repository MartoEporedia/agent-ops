//go:build linux

// ops-logscan: deterministic log analysis (no LLM), root, hourly timer.
//
// Reads the nginx access logs (OPS_NGINX_ACCESS_GLOBS, opened safely) and the SSH
// journal, and writes only aggregated, pseudonymized results for the agent:
//
//	/var/lib/ops/reports/logscan/incidents.json   security incidents, deduplicated
//	/var/lib/ops/reports/logscan/paths.tsv        normalized routes by traffic (e2e/smoke)
//	/var/lib/ops/reports/logscan/scanners.tsv     scanner noise, apart from real paths
//
// Clients become HMAC pseudonyms with a root-only monthly key; pseudonyms.json (root
// 0600, with retention) lets root resolve them for `ops ban`. Same files and formats as
// the Python version, so switching keeps existing pseudonyms resolvable.
//
//	ops-logscan                                   analyse the last OPS_LOGSCAN_WINDOW hours
//	ops-logscan --resolve <pseudonym>             print the real value (root only)
//	ops-logscan --resolve-for-ban <pseudonym>     same, with the ban safeguards
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MartoEporedia/agent-ops/internal/opsconf"
)

var (
	C            opsconf.Conf
	out, state   string
	windowH      int
	retentionD   int
	accessGlobs  []string
	brute, flood int
	spike5xx     int
	sshFail      int
	wpLogin      int
	trustedOwner map[string]bool
	spaSites     map[string]bool
	spaTol       int
	phpEmpty     int // a .php answered 200 with fewer bytes was executed, not leaked
	scannerUA    *regexp.Regexp
)

var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}

var (
	sensitive = regexp.MustCompile(`(?i)(^|/)(\.env|\.git|\.svn|\.hg|\.DS_Store|wp-config\.php|config\.php|\.aws|\.ssh|id_rsa|` +
		`phpinfo\.php|server-status|actuator)|/phpmyadmin|/adminer|/vendor/phpunit|/cgi-bin/|/boaform|/HNAP1`)
	attacks = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"traversal", regexp.MustCompile(`(?i)\.\./|%2e%2e|%252e`)},
		{"sqli", regexp.MustCompile(`(?i)(union(\s|%20|\+)+select|'(\s|%20)*or(\s|%20)+'?1|sleep\(|benchmark\(|information_schema)`)},
		{"xss", regexp.MustCompile(`(?i)(<script|%3cscript|javascript:|onerror=)`)},
		{"rce", regexp.MustCompile(`(?i)(;|%3b|\|)(\s|%20)*(wget|curl|sh|bash)\b|\$\{jndi:|/bin/sh`)},
	}
	lineRe = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "[^"]*" "([^"]*)")?`)
	// the whole raw path (no query): an optional directory, then the config file; no
	// PATH_INFO, no other .php segment, nothing under phpunit/cgi-bin/uploads
	configPHP = regexp.MustCompile(`(?i)^(/[A-Za-z0-9_-]{1,40})?/(wp-config|config)\.php$`)
	loginRe   = regexp.MustCompile(`(?i)^(/[A-Za-z0-9_-]{1,40})?/(wp-login|xmlrpc)\.php$`)
	sshOK     = regexp.MustCompile(`sshd\[\d+\]: Accepted (\w+) for (\S{1,64}) from (\S+) port \d+(?: ssh2)?(?:: \S+ (SHA256:\S+))?$`)
	sshBad    = regexp.MustCompile(`sshd\[\d+\]: (?:Failed \w+ for (?:invalid user )?\S{0,64}|Invalid user \S{0,64}) from (\S+) port \d+(?: ssh2)?$`)
)

func setup() {
	path := "/etc/ops/ops.conf"
	if p := os.Getenv("OPS_CONF"); p != "" && os.Getenv("SUDO_USER") == "" {
		path = p
	}
	C = opsconf.Load(path)
	mods := " " + C.Get("OPS_MODULES", "") + " "
	out = filepath.Join(C.Get("OPS_REPORTS", "/var/lib/ops/reports"), "logscan")
	state = C.Get("OPS_LOGSCAN_STATE", "/var/lib/ops/logscan")
	windowH = C.Int("OPS_LOGSCAN_WINDOW", 24)
	retentionD = C.Int("OPS_LOGSCAN_RETENTION_DAYS", 14)
	accessGlobs = C.Words("OPS_NGINX_ACCESS_GLOBS", "/var/log/nginx/access.log")
	if strings.Contains(mods, " cloudpanel ") {
		accessGlobs = append(accessGlobs, "/home/*/logs/nginx/access.log")
	}
	brute, flood = C.Int("OPS_LOGSCAN_BRUTE", 30), C.Int("OPS_LOGSCAN_FLOOD", 5000)
	spike5xx, sshFail = C.Int("OPS_LOGSCAN_5XX", 50), C.Int("OPS_LOGSCAN_SSH_FAIL", 20)
	wpLogin = C.Int("OPS_LOGSCAN_WP_LOGIN", 50)
	trustedOwner = set(C.Words("OPS_LOGSCAN_TRUSTED_OWNERS", "root www-data nginx"))
	spaSites = set(C.Words("OPS_LOGSCAN_SPA_SITES", ""))
	spaTol = C.Int("OPS_LOGSCAN_SPA_TOLERANCE", 64)
	phpEmpty = C.Int("OPS_LOGSCAN_PHP_EMPTY", 64)
	ua := `zgrab|masscan|nmap|nikto|sqlmap|nuclei|httpx|gobuster|dirbuster|wpscan|censys|shodan|expanse|l9explore|internetmeasurement`
	for _, x := range C.Words("OPS_LOGSCAN_SCANNER_UA", "") {
		ua += "|" + regexp.QuoteMeta(x)
	}
	scannerUA = regexp.MustCompile("(?i)(" + ua + ")")
}

func set(l []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range l {
		m[x] = true
	}
	return m
}

// ---------------- pseudonyms ----------------

type entry struct {
	Value     string  `json:"value"`
	Seen      float64 `json:"seen"`
	Bannable  bool    `json:"bannable"`
	Protected bool    `json:"protected"`
}

type pseudonyms struct {
	key []byte
	m   map[string]*entry
}

// monthly key, root-only; old keys are deleted so old pseudonyms link to nothing.
// Fails closed: without a valid 32-byte key no pseudonym is computed (an empty or
// partial key would make pseudonyms computable by anyone).
func loadKey() []byte {
	if err := os.MkdirAll(state, 0o700); err != nil {
		fatal("state directory: %v", err)
	}
	path := filepath.Join(state, "key-"+time.Now().UTC().Format("200601"))
	if _, err := os.Stat(path); err != nil {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			fatal("random key: %v", err)
		}
		tmp, err := os.CreateTemp(state, ".key-*")
		if err != nil {
			fatal("key: %v", err)
		}
		_, werr := tmp.Write(k)
		serr := tmp.Sync()
		cerr := tmp.Close()
		if werr != nil || serr != nil || cerr != nil {
			os.Remove(tmp.Name())
			fatal("key: write failed")
		}
		if err := os.Link(tmp.Name(), path); err != nil && !os.IsExist(err) { // never overwrite
			os.Remove(tmp.Name())
			fatal("key: %v", err)
		}
		os.Remove(tmp.Name())
	}
	k, err := os.ReadFile(path)
	if err != nil || len(k) != 32 {
		fatal("key %s unreadable or corrupt (remove it to start a new month of pseudonyms)", path)
	}
	old, _ := filepath.Glob(filepath.Join(state, "key-*"))
	for _, o := range old {
		if o != path {
			os.Remove(o)
		}
	}
	return k
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "ops-logscan: "+format+"\n", a...)
	os.Exit(1)
}

func newPseudonyms() *pseudonyms {
	p := &pseudonyms{key: loadKey(), m: map[string]*entry{}}
	if b, err := os.ReadFile(filepath.Join(state, "pseudonyms.json")); err == nil {
		json.Unmarshal(b, &p.m)
	}
	cut := float64(time.Now().Unix() - int64(retentionD)*86400)
	for k, v := range p.m {
		if v == nil || v.Seen < cut {
			delete(p.m, k)
		}
	}
	return p
}

func (p *pseudonyms) of(value, kind string, protected bool) string {
	h := hmac.New(sha256.New, p.key)
	h.Write([]byte(value))
	name := kind + "-" + hex.EncodeToString(h.Sum(nil))[:10]
	e := p.m[name]
	if e == nil {
		e = &entry{Value: value}
		p.m[name] = e
	}
	e.Seen = float64(time.Now().UnixNano()) / 1e9
	e.Protected = e.Protected || protected
	return name
}

func (p *pseudonyms) mark(name string) {
	if e := p.m[name]; e != nil {
		e.Bannable = true
	}
}

func (p *pseudonyms) save() {
	b, _ := json.Marshal(p.m)
	tmp := filepath.Join(state, "pseudonyms.json.tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Chmod(tmp, 0o600)
		os.Rename(tmp, filepath.Join(state, "pseudonyms.json"))
	}
}

// ---------------- normalization ----------------

var (
	segEmail = regexp.MustCompile(`(?i)^[^@]+@[^@]+\.[a-z]{2,}$`)
	segUUID  = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	segHex   = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	segID    = regexp.MustCompile(`^\d+$`)
	segTok   = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
	segSafe  = regexp.MustCompile(`^(\{[a-z]+\}|[A-Za-z0-9._-]{0,24})$`)
)

// normalize templates ids, uuids, e-mails and tokens, drops the query string, and lets
// only short safe segments reach the agent (no free text).
func normalize(path string) string {
	p := strings.SplitN(strings.SplitN(path, "?", 2)[0], "#", 2)[0]
	if len(p) > 200 {
		p = p[:200]
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case i == 0 && s == "":
		case segEmail.MatchString(s):
			segs[i] = "{email}"
		case segUUID.MatchString(s):
			segs[i] = "{uuid}"
		case segHex.MatchString(s):
			segs[i] = "{hex}"
		case segID.MatchString(s):
			segs[i] = "{id}"
		case segTok.MatchString(s):
			segs[i] = "{token}"
		case !segSafe.MatchString(s):
			segs[i] = "{x}"
		}
	}
	r := strings.Join(segs, "/")
	if len(r) > 120 {
		r = r[:120]
	}
	if r == "" {
		return "/"
	}
	return r
}

// ---------------- reading ----------------

// readLines opens the log once; every check runs on the descriptors: the file is the
// path itself (no symlink), regular, and trusted if file and directory are owned by
// OPS_LOGSCAN_TRUSTED_OWNERS and the directory is not writable by others.
func readLines(path string) ([]string, bool) {
	dfd, err := syscall.Open(filepath.Dir(path), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	defer syscall.Close(dfd)
	fd, err := syscall.Openat(dfd, filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	if real, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd)); err != nil || real != path {
		return nil, false
	}
	var st, dst syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || syscall.Fstat(dfd, &dst) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, false
	}
	trusted := trustedOwner[owner(st.Uid)] && trustedOwner[owner(dst.Uid)] && dst.Mode&0o002 == 0
	const max = 64 << 20
	off := st.Size - max
	if off < 0 {
		off = 0
	}
	buf := make([]byte, st.Size-off)
	f.ReadAt(buf, off)
	lines := strings.Split(strings.TrimRight(string(buf), "\n"), "\n")
	if off > 0 && len(lines) > 0 {
		lines = lines[1:]
	}
	return lines, trusted
}

func owner(uid uint32) string {
	u, err := user.LookupId(strconv.Itoa(int(uid)))
	if err != nil {
		return "?"
	}
	return u.Username
}

func siteOf(path string) string {
	if m := regexp.MustCompile(`^/home/([^/]+)/`).FindStringSubmatch(path); m != nil {
		return m[1]
	}
	return "default"
}

func validIP(s string) bool { return net.ParseIP(s) != nil }

// ---------------- analysis ----------------

type incident struct {
	Kind     string  `json:"kind"`
	Severity string  `json:"severity"`
	Where    string  `json:"where"`
	Client   string  `json:"client"`
	Detail   string  `json:"detail"`
	Count    int     `json:"count"`
	First    any     `json:"first"`
	Last     any     `json:"last"`
	first    float64 // epoch, for min/max
	last     float64
	seq      int
}

type key3 struct {
	site, c string
	trusted bool
}

type route struct{ site, method, path string }

type counter[K comparable] struct {
	n     map[K]int
	order []K
}

func newCounter[K comparable]() *counter[K] { return &counter[K]{n: map[K]int{}} }
func (c *counter[K]) add(k K, d int) {
	if _, ok := c.n[k]; !ok {
		c.order = append(c.order, k)
	}
	c.n[k] += d
}

type analysis struct {
	ps       *pseudonyms
	inc      map[string]*incident
	seq      int
	routes   map[route]map[string]int
	rorder   []route
	scanners *counter[[2]string]
}

func (a *analysis) add(kind, severity, where, client, detail string, t float64, trusted bool) {
	if trusted && client != "-" {
		a.ps.mark(client)
	}
	k := kind + "\x00" + where + "\x00" + client + "\x00" + detail
	e := a.inc[k]
	if e == nil {
		a.seq++
		e = &incident{Kind: kind, Severity: severity, Where: where, Client: client, Detail: detail, first: t, last: t, seq: a.seq}
		a.inc[k] = e
	}
	e.Count++
	e.first, e.last = math.Min(e.first, t), math.Max(e.last, t)
}

func analyse() *analysis {
	now := float64(time.Now().Unix())
	cut := now - float64(windowH*3600)
	a := &analysis{ps: newPseudonyms(), inc: map[string]*incident{}, routes: map[route]map[string]int{}, scanners: newCounter[[2]string]()}
	perClient, denied := newCounter[key3](), newCounter[key3]()
	s5 := newCounter[string]()
	type login struct {
		n       int
		clients map[string]bool
	}
	logins := map[string]*login{}
	var loginOrder []string
	homeSize := map[string]map[string]int{}
	type hit struct {
		site, c, method, npath, size, raw string
		t                                 float64
		trusted                           bool
	}
	var hits []hit

	for _, g := range accessGlobs {
		files, _ := filepath.Glob(g)
		for _, f := range files {
			if real, err := filepath.EvalSymlinks(f); err != nil || real != f {
				continue
			}
			site := siteOf(f)
			lines, trusted := readLines(f)
			for _, line := range lines {
				m := lineRe.FindStringSubmatch(line)
				if m == nil {
					continue
				}
				ip, ts, method, path, status, size, ua := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
				tt, err := time.Parse("02/Jan/2006:15:04:05 -0700", ts) // the log's own offset
				if err != nil {
					continue
				}
				t := float64(tt.Unix())
				if t < cut || !validIP(ip) {
					continue
				}
				c := a.ps.of(ip, "c", false)
				st, _ := strconv.Atoi(status)
				if !methods[method] {
					method = "OTHER"
				}
				perClient.add(key3{site, c, trusted}, 1)
				npath := normalize(path)
				attack := ""
				for _, at := range attacks {
					if at.re.MatchString(path) {
						attack = at.name
						break
					}
				}
				raw := strings.SplitN(path, "?", 2)[0]
				isSens := sensitive.MatchString(raw)
				scanner := ua != "" && scannerUA.MatchString(ua)
				if attack != "" {
					sev := "medium"
					if st < 400 {
						sev = "high"
					}
					a.add("attack:"+attack, sev, site, c, fmt.Sprintf("%s %s -> %d", method, npath, st), t, trusted)
				}
				// baseline of the catch-all page: trusted logs (or declared SPA sites), exact "/"
				if (trusted || spaSites[site]) && method == "GET" && path == "/" && st == 200 && size != "-" {
					if homeSize[site] == nil {
						homeSize[site] = map[string]int{}
					}
					homeSize[site][size]++
				}
				switch {
				case method == "POST" && !isSens && loginRe.MatchString(raw):
					l := logins[site]
					if l == nil {
						l = &login{clients: map[string]bool{}}
						logins[site] = l
						loginOrder = append(loginOrder, site)
					}
					l.n++
					l.clients[c] = true
					a.scanners.add([2]string{site, npath}, 1)
				case isSens:
					if st == 200 {
						hits = append(hits, hit{site, c, method, npath, size, raw, t, trusted})
					}
					a.scanners.add([2]string{site, npath}, 1)
				case scanner || attack != "":
					a.scanners.add([2]string{site, npath}, 1)
				default:
					r := route{site, method, npath}
					if a.routes[r] == nil {
						a.routes[r] = map[string]int{}
						a.rorder = append(a.rorder, r)
					}
					a.routes[r][status[:1]+"xx"]++
				}
				if st == 401 || st == 403 {
					denied.add(key3{site, c, trusted}, 1)
				}
				if st >= 500 {
					s5.add(site, 1)
				}
			}
		}
	}
	// a sensitive path answered like the home page is a catch-all fallback, not a leak
	dominant := map[string]string{}
	for site, sizes := range homeSize {
		best, n := "", 0
		for sz, k := range sizes {
			if k > n || (k == n && sz < best) {
				best, n = sz, k
			}
		}
		if n >= 3 {
			dominant[site] = best
		}
	}
	// declared SPA sites: the operator vouches for the fallback, so any size seen for "/"
	// (even once) counts, within the tolerance
	near := func(site, size string) bool {
		x, err := strconv.Atoi(size)
		if err != nil {
			return false
		}
		for sz := range homeSize[site] {
			if y, err := strconv.Atoi(sz); err == nil && abs(x-y) <= spaTol {
				return true
			}
		}
		return false
	}
	fallback := newCounter[string]()
	for _, h := range hits {
		// PHP runs wp-config.php/config.php and prints nothing: a near-empty 200 is not the source
		// only config files, matched on the exact last segment: exploit paths such as
		// /vendor/phpunit/.../eval-stdin.php also answer 200 with a small body and stay critical
		if n, err := strconv.Atoi(h.size); err == nil && n < phpEmpty && configPHP.MatchString(h.raw) {
			a.add("sensitive-php-executed", "info", h.site, h.c, h.method+" "+h.npath+" (empty body: executed, not leaked)", h.t, h.trusted)
			continue
		}
		spa := spaSites[h.site] && h.size != "-" && near(h.site, h.size)
		if spa || (h.size != "-" && dominant[h.site] == h.size) {
			fallback.add(h.site, 1)
		} else {
			a.add("sensitive-path-200", "critical", h.site, h.c, h.method+" "+h.npath, h.t, h.trusted)
		}
	}
	for _, site := range fallback.order {
		a.add("sensitive-path-fallback", "info", site, "-", fmt.Sprintf("%d sensitive paths answered with the home page (catch-all)", fallback.n[site]), now, false)
	}
	for _, site := range loginOrder {
		if l := logins[site]; l.n >= wpLogin {
			a.add("login-flood", "high", site, "-", fmt.Sprintf("%d login POSTs from %d clients", l.n, len(l.clients)), now, false)
		}
	}
	for _, k := range denied.order {
		if n := denied.n[k]; n >= brute {
			a.add("brute-force", "high", k.site, k.c, fmt.Sprintf("%d denied requests (401/403)", n), now, k.trusted)
		}
	}
	for _, k := range perClient.order {
		if n := perClient.n[k]; n >= flood {
			a.add("flood", "medium", k.site, k.c, fmt.Sprintf("%d requests", n), now, k.trusted)
		}
	}
	for _, site := range s5.order {
		if n := s5.n[site]; n >= spike5xx {
			a.add("5xx-spike", "medium", site, "-", fmt.Sprintf("%d responses 5xx", n), now, false)
		}
	}
	a.ssh(cut, now)
	a.ps.save()
	return a
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (a *analysis) ssh(cut, now float64) {
	b, err := exec.Command("journalctl", "-u", "ssh", "-u", "sshd", "--since", fmt.Sprintf("@%d", int64(cut)), "--no-pager", "-o", "short-unix").Output()
	if err != nil && len(b) == 0 {
		return
	}
	fails := newCounter[string]()
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		t, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		// sshd messages, anchored on the fixed tail: a user name cannot fake the address
		if m := sshOK.FindStringSubmatch(line); m != nil && validIP(m[3]) {
			d := m[1] + " as " + a.ps.of(m[2], "u", false)
			if m[4] != "" {
				d += " key " + cutS(m[4], 20)
			}
			a.add("ssh-login", "info", "ssh", a.ps.of(m[3], "c", true), d, t, false)
			continue
		}
		if m := sshBad.FindStringSubmatch(line); m != nil && validIP(m[1]) {
			fails.add(a.ps.of(m[1], "c", false), 1)
		}
	}
	for _, c := range fails.order {
		if n := fails.n[c]; n >= sshFail {
			a.add("ssh-brute-force", "medium", "ssh", c, fmt.Sprintf("%d failed attempts", n), now, true)
		}
	}
}

func cutS(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func iso(t float64) string { return time.Unix(int64(t), 0).UTC().Format("2006-01-02T15:04:05Z") }

func (a *analysis) write() error {
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	order := map[string]int{"critical": 0, "high": 1, "medium": 2, "info": 3}
	var items []*incident
	for _, e := range a.inc {
		items = append(items, e)
	}
	sort.SliceStable(items, func(i, j int) bool {
		x, y := items[i], items[j]
		if order[x.Severity] != order[y.Severity] {
			return order[x.Severity] < order[y.Severity]
		}
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		return x.seq < y.seq
	})
	for _, e := range items {
		e.First, e.Last = iso(e.first), iso(e.last)
	}
	if items == nil {
		items = []*incident{}
	}
	b, _ := json.MarshalIndent(map[string]any{"window_hours": windowH, "generated": time.Now().UTC().Format("2006-01-02T15:04:05Z"), "incidents": items}, "", " ")
	if err := os.WriteFile(filepath.Join(out, "incidents.json"), b, 0o600); err != nil {
		return err
	}
	var p strings.Builder
	p.WriteString("requests\tsite\tmethod\tpath\t2xx\t3xx\t4xx\t5xx\n")
	rs := append([]route(nil), a.rorder...)
	total := func(r route) int {
		n := 0
		for _, v := range a.routes[r] {
			n += v
		}
		return n
	}
	sort.SliceStable(rs, func(i, j int) bool { return total(rs[i]) > total(rs[j]) })
	for _, r := range rs {
		c := a.routes[r]
		fmt.Fprintf(&p, "%d\t%s\t%s\t%s\t%d\t%d\t%d\t%d\n", total(r), r.site, r.method, r.path, c["2xx"], c["3xx"], c["4xx"], c["5xx"])
	}
	os.WriteFile(filepath.Join(out, "paths.tsv"), []byte(p.String()), 0o600)
	var s strings.Builder
	s.WriteString("requests\tsite\tpath\n")
	ks := append([][2]string(nil), a.scanners.order...)
	sort.SliceStable(ks, func(i, j int) bool { return a.scanners.n[ks[i]] > a.scanners.n[ks[j]] })
	for i, k := range ks {
		if i >= 500 {
			break
		}
		fmt.Fprintf(&s, "%d\t%s\t%s\n", a.scanners.n[k], k[0], k[1])
	}
	os.WriteFile(filepath.Join(out, "scanners.tsv"), []byte(s.String()), 0o600)
	for _, n := range []string{"incidents.json", "paths.tsv", "scanners.tsv"} {
		os.Chmod(filepath.Join(out, n), 0o600)
	}
	return nil
}

// ---------------- resolve ----------------

var pseudoRe = regexp.MustCompile(`^[cu]-[0-9a-f]{10}$`)

func resolve(p string, ban bool) int {
	if !pseudoRe.MatchString(p) {
		fmt.Fprintln(os.Stderr, "invalid pseudonym")
		return 2
	}
	var m map[string]*entry
	if b, err := os.ReadFile(filepath.Join(state, "pseudonyms.json")); err == nil {
		json.Unmarshal(b, &m)
	}
	e := m[p]
	if e == nil {
		fmt.Fprintln(os.Stderr, "unknown or expired pseudonym")
		return 3
	}
	if ban {
		ip := net.ParseIP(e.Value)
		switch {
		case e.Protected:
			fmt.Fprintln(os.Stderr, "refused: this client has logged in over SSH (it may be you)")
			return 4
		case !e.Bannable:
			fmt.Fprintln(os.Stderr, "refused: no incident from a trusted log (a site user could have written it)")
			return 4
		case ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsMulticast() || ip.IsUnspecified() || reserved(ip):
			fmt.Fprintln(os.Stderr, "refused: not a public address")
			return 4
		case ignored(ip):
			fmt.Fprintln(os.Stderr, "refused: in fail2ban ignoreip")
			return 4
		}
	}
	fmt.Println(e.Value)
	return 0
}

// reserved: documentation, benchmarking, shared, reserved ranges (as Python's is_reserved/is_private)
var reservedNets = func() []*net.IPNet {
	var l []*net.IPNet
	for _, c := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32", "2001:db8::/32", "100::/64", "2001::/23"} {
		_, n, _ := net.ParseCIDR(c)
		l = append(l, n)
	}
	return l
}()

func reserved(ip net.IP) bool {
	for _, n := range reservedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func ignored(ip net.IP) bool {
	b, err := exec.Command("fail2ban-client", "get", C.Get("OPS_BAN_JAIL", "agent-ops"), "ignoreip").Output()
	if err != nil {
		return false
	}
	for _, tok := range regexp.MustCompile(`[0-9a-fA-F:.]+(?:/\d+)?`).FindAllString(string(b), -1) {
		if !strings.Contains(tok, "/") {
			if x := net.ParseIP(tok); x != nil && x.Equal(ip) {
				return true
			}
			continue
		}
		if _, n, err := net.ParseCIDR(tok); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func main() {
	setup()
	if len(os.Args) > 1 && (os.Args[1] == "--resolve" || os.Args[1] == "--resolve-for-ban") {
		p := ""
		if len(os.Args) > 2 {
			p = os.Args[2]
		}
		os.Exit(resolve(p, os.Args[1] == "--resolve-for-ban"))
	}
	if err := analyse().write(); err != nil {
		fmt.Fprintln(os.Stderr, "ops-logscan:", err)
		os.Exit(1)
	}
}
