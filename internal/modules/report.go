package modules

import (
	"bufio"
	"embed"
	"encoding/json"
	"html/template"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	. "github.com/MartoEporedia/agent-ops/internal/ops"
)

// `ops html`: the last scan as one self-contained HTML page (no scripts, no external
// resources, a CSP that forbids both). Every value comes from scanner output, i.e. from
// third parties (CVE titles, package names, image labels): html/template escapes all of
// it, and links are built only from IDs that match a strict pattern.

//go:embed report.html.tmpl
var reportFS embed.FS

var reportTmpl = template.Must(template.New("report.html.tmpl").Funcs(template.FuncMap{
	"advisory": advisoryURL,
	"add":      func(a, b float64) float64 { return a + b },
	"sub":      func(a, b float64) float64 { return a - b },
}).ParseFS(reportFS, "report.html.tmpl"))

var (
	reCVE  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	reGHSA = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
)

// advisoryURL: a link for well-formed IDs only; anything else is shown as plain text.
func advisoryURL(id string) string {
	switch {
	case reCVE.MatchString(id):
		return "https://nvd.nist.gov/vuln/detail/" + id
	case reGHSA.MatchString(id):
		return "https://github.com/advisories/" + id
	}
	return ""
}

type rFinding struct {
	Where, ID, Pkg, Installed, Fixed, Severity, Title, Src string
	Class, Type                                            string   // os-pkgs/lang-pkgs; debian, python-pkg...
	SrcPkg, Status                                         string   // source package; vendor status (affected, will_not_fix...)
	Bins                                                   []string // the binary packages of a grouped finding
	KEV                                                    bool
	Accepted                                               string // "until YYYY-MM-DD"
	BuildOnly                                              bool   // headers, compilers: listed, not counted
	New                                                    bool
}

func (f rFinding) key() string { return f.Where + "\x00" + f.ID + "\x00" + f.Pkg }

// BinList: the binary packages behind a grouped finding, when they say more than its name.
func (f rFinding) BinList() string {
	if len(f.Bins) == 0 || (len(f.Bins) == 1 && f.Bins[0] == f.Pkg) {
		return ""
	}
	return strings.Join(f.Bins, ", ")
}

// StatusNote: the vendor's decision when it is not simply "affected" or "fixed".
func (f rFinding) StatusNote() string {
	switch f.Status {
	case "will_not_fix":
		return "vendor: won't fix"
	case "fix_deferred":
		return "vendor: fix deferred"
	case "end_of_life":
		return "vendor: end of life"
	}
	return ""
}

type rTarget struct {
	Name, Kind                        string
	Critical, High, KEV, Fixable, New int
	Findings                          []rFinding
	Spark                             *sparkline // critical+high in recent scans, from history.jsonl
}

type rCoverage struct{ Status, Target, Detail string }

type rTop struct {
	ID, Severity, Title  string
	KEV                  bool
	Pkgs, Fixed, Targets []string // unique, sorted
}

type reportData struct {
	Host, Scan, Generated, TrivyDB, KEVDate     string
	HasPrev                                     bool
	Critical, High, KEV, Fixable, New, Accepted int
	BuildOnly, NoFix                            int
	Upgrades                                    []rUpgrade
	MoreUpgrades                                int
	Waiting                                     []rUpgrade // no fix yet, by source package
	MoreWaiting                                 int
	Targets                                     []rTarget
	Top                                         []rTop
	Resolved                                    []rFinding
	NotScanned, Coverage                        []rCoverage
	Inventory                                   string
	History                                     *historyView // nil below two scans
}

func readFindings(path string) ([]rFinding, bool) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer fh.Close()
	var out []rFinding
	seen := map[string]bool{}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var x struct{ Where, ID, Pkg, Installed, Fixed, Severity, Title, Src, Class, Type, SrcPkg, Status string }
		if json.Unmarshal(sc.Bytes(), &x) != nil || x.Where == "" || x.ID == "" {
			continue
		}
		f := rFinding{Where: x.Where, ID: x.ID, Pkg: x.Pkg, Installed: x.Installed, Fixed: x.Fixed,
			Severity: x.Severity, Title: x.Title, Src: x.Src, Class: x.Class, Type: x.Type, SrcPkg: x.SrcPkg, Status: x.Status}
		if !seen[f.key()] {
			seen[f.key()] = true
			out = append(out, f)
		}
	}
	return out, true
}

// Build-only OS packages: kernel headers, -dev packages, compilers and binutils. In an image
// they are leftovers of the build, in a host they are not the running kernel; their CVEs are
// real but rarely reachable. Listed, not counted (KEV ones always count). OPS_CVE_BUILD_ONLY
// replaces the pattern; "none" turns it off.
const buildOnlyDefault = `^(linux-libc-dev|linux-headers(-.*)?|.+-dev|gcc|gcc-[0-9.]+(-.+)?|cpp|cpp-[0-9.]+(-.+)?|g\+\+(-.+)?|binutils(-.+)?|make|patch|build-essential)$`

func buildOnlyRe(o *Ops) *regexp.Regexp {
	v := o.Conf.Get("OPS_CVE_BUILD_ONLY", buildOnlyDefault)
	if v == "none" || v == "" {
		return nil
	}
	re, err := regexp.Compile(v)
	if err != nil {
		return regexp.MustCompile(buildOnlyDefault)
	}
	return re
}

// rUpgrade: one package upgrade and every counted finding it closes.
type rUpgrade struct {
	Pkg, Fixed, Type, Action string
	Findings, Critical, High int
	KEV                      int
	NotPlanned               int // no fix yet: the vendor won't fix, deferred it, or the release is end of life
	Targets                  []string
}

const (
	maxUpgrades = 20
	maxWaiting  = 10
)

func sevRank(s string) int {
	switch s {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	}
	return 2
}

func targetKind(f rFinding) (name, kind string) {
	switch {
	case strings.HasPrefix(f.Where, "host:"):
		return strings.TrimPrefix(f.Where, "host:"), "host"
	case strings.HasPrefix(f.Where, "image:") && strings.HasPrefix(f.Src, "registry:"):
		return strings.TrimPrefix(f.Where, "image:"), strings.TrimPrefix(f.Src, "registry:")
	case strings.HasPrefix(f.Where, "image:"):
		return strings.TrimPrefix(f.Where, "image:"), "running"
	}
	return f.Where, "other"
}

func buildReport(o *Ops, now time.Time) (reportData, bool) {
	d := reportData{Generated: now.UTC().Format("2006-01-02 15:04 UTC")}
	d.Host, _ = os.Hostname()
	f := o.Reports + "/cve.jsonl"
	cur, ok := readFindings(f)
	if !ok {
		return d, false
	}
	if st, err := os.Stat(f); err == nil {
		d.Scan = st.ModTime().UTC().Format("2006-01-02 15:04 UTC")
	}
	prev, hasPrev := readFindings(o.Reports + "/cve.prev.jsonl")
	d.HasPrev = hasPrev
	kev := map[string]bool{}
	if b, err := os.ReadFile(o.Reports + "/kev.txt"); err == nil {
		for _, id := range strings.Fields(string(b)) {
			kev[id] = true
		}
		if st, err := os.Stat(o.Reports + "/kev.txt"); err == nil {
			d.KEVDate = st.ModTime().UTC().Format("2006-01-02")
		}
	}
	rules := loadAccepted(o.Conf.Get("OPS_ACCEPTED", "/etc/ops/accepted-risks.tsv"))
	buildOnly := buildOnlyRe(o)
	ups := map[string]*rUpgrade{}
	waits := map[string]*rUpgrade{}
	upHostOnly := map[string]bool{}
	before := map[string]bool{}
	for _, p := range prev {
		before[p.key()] = true
	}
	now_ := map[string]bool{}
	targets := map[string]*rTarget{}
	top := map[string]*rTop{}
	// One finding per vulnerability, target and source package: ffmpeg's seven libraries with
	// the same 48 CVEs are 48 findings, not 336. The diff with the previous scan stays per
	// binary package (a group is new if any of its binaries is).
	var groups []rFinding
	gi := map[string]int{}
	for _, x := range cur {
		now_[x.key()] = true
		x.KEV = kev[x.ID]
		for _, r := range rules {
			if (r.cve == "*" || r.cve == x.ID) && match(r.pkg, x.Pkg) && match(r.where, x.Where) {
				x.Accepted = "until " + r.until
				break
			}
		}
		x.New = hasPrev && !before[x.key()]
		x.BuildOnly = x.Accepted == "" && !x.KEV && buildOnly != nil && x.Class != "lang-pkgs" && buildOnly.MatchString(x.Pkg)
		x.Bins = []string{x.Pkg}
		if x.SrcPkg != "" {
			x.Pkg = x.SrcPkg
		}
		k := x.Where + "\x00" + x.ID + "\x00" + x.Pkg + "\x00" + x.Accepted + "\x00" + strconv.FormatBool(x.BuildOnly)
		if i, ok := gi[k]; ok {
			g := &groups[i]
			g.Bins = addUnique(g.Bins, x.Bins[0])
			g.New = g.New || x.New
			if g.Fixed == "" {
				g.Fixed = x.Fixed
			}
			continue
		}
		gi[k] = len(groups)
		groups = append(groups, x)
	}
	for _, x := range groups {
		name, kind := targetKind(x)
		t := targets[x.Where]
		if t == nil {
			t = &rTarget{Name: name, Kind: kind}
			targets[x.Where] = t
		}
		t.Findings = append(t.Findings, x)
		if x.Accepted != "" {
			d.Accepted++
			continue // accepted risks are listed, not counted
		}
		if x.BuildOnly {
			d.BuildOnly++
			continue
		}
		if x.Fixed == "" {
			d.NoFix++
			k := x.Type + "\x00" + x.Pkg
			w := waits[k]
			if w == nil {
				w = &rUpgrade{Pkg: x.Pkg, Type: x.Type}
				waits[k] = w
			}
			w.Findings++
			if x.Severity == "CRITICAL" {
				w.Critical++
			} else {
				w.High++
			}
			if x.StatusNote() != "" {
				w.NotPlanned++
			}
			w.Targets = addUnique(w.Targets, name)
		} else {
			k := x.Class + "\x00" + x.Type + "\x00" + x.Pkg + "\x00" + x.Fixed
			u := ups[k]
			if u == nil {
				u = &rUpgrade{Pkg: x.Pkg, Fixed: x.Fixed, Type: x.Type}
				if x.Class == "lang-pkgs" {
					u.Action = "update the dependency"
				}
				ups[k] = u
				upHostOnly[k] = true
			}
			u.Findings++
			switch x.Severity {
			case "CRITICAL":
				u.Critical++
			case "HIGH":
				u.High++
			}
			if x.KEV {
				u.KEV++
			}
			u.Targets = addUnique(u.Targets, name)
			if kind != "host" {
				upHostOnly[k] = false
			}
		}
		switch x.Severity {
		case "CRITICAL":
			t.Critical++
			d.Critical++
		case "HIGH":
			t.High++
			d.High++
		}
		if x.KEV {
			t.KEV++
			d.KEV++
		}
		if x.Fixed != "" {
			t.Fixable++
			d.Fixable++
		}
		if x.New {
			t.New++
			d.New++
		}
		// "fix first": exploited (KEV) or critical with a fix, one row per vulnerability
		if x.KEV || (x.Severity == "CRITICAL" && x.Fixed != "") {
			p := top[x.ID]
			if p == nil {
				p = &rTop{ID: x.ID, Severity: x.Severity, Title: x.Title, KEV: x.KEV}
				top[x.ID] = p
			}
			p.Pkgs = addUnique(p.Pkgs, x.Pkg)
			p.Fixed = addUnique(p.Fixed, x.Fixed)
			p.Targets = addUnique(p.Targets, name)
		}
	}
	for _, t := range targets {
		sort.Slice(t.Findings, func(i, j int) bool {
			a, b := t.Findings[i], t.Findings[j]
			if (a.Accepted == "" && !a.BuildOnly) != (b.Accepted == "" && !b.BuildOnly) {
				return a.Accepted == "" && !a.BuildOnly
			}
			if a.KEV != b.KEV {
				return a.KEV
			}
			if sevRank(a.Severity) != sevRank(b.Severity) {
				return sevRank(a.Severity) < sevRank(b.Severity)
			}
			if (a.Fixed != "") != (b.Fixed != "") {
				return a.Fixed != ""
			}
			return a.ID+a.Pkg < b.ID+b.Pkg
		})
		d.Targets = append(d.Targets, *t)
	}
	sort.Slice(d.Targets, func(i, j int) bool {
		a, b := d.Targets[i], d.Targets[j]
		if a.KEV != b.KEV {
			return a.KEV > b.KEV
		}
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		if a.High != b.High {
			return a.High > b.High
		}
		return a.Name < b.Name
	})
	for _, p := range top {
		d.Top = append(d.Top, *p)
	}
	sort.Slice(d.Top, func(i, j int) bool {
		a, b := d.Top[i], d.Top[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if len(a.Targets) != len(b.Targets) {
			return len(a.Targets) > len(b.Targets)
		}
		return a.ID < b.ID
	})
	for k, u := range ups {
		if u.Action == "" {
			if upHostOnly[k] {
				u.Action = "upgrade the package"
			} else {
				u.Action = "rebuild on an updated base image (or upgrade it in the Dockerfile)"
			}
		}
		d.Upgrades = append(d.Upgrades, *u)
	}
	sort.Slice(d.Upgrades, func(i, j int) bool {
		a, b := d.Upgrades[i], d.Upgrades[j]
		if a.KEV != b.KEV {
			return a.KEV > b.KEV
		}
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		if a.Findings != b.Findings {
			return a.Findings > b.Findings
		}
		return a.Pkg+a.Fixed < b.Pkg+b.Fixed
	})
	for _, w := range waits {
		d.Waiting = append(d.Waiting, *w)
	}
	sort.Slice(d.Waiting, func(i, j int) bool {
		a, b := d.Waiting[i], d.Waiting[j]
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		if a.Findings != b.Findings {
			return a.Findings > b.Findings
		}
		return a.Pkg < b.Pkg
	})
	if len(d.Waiting) > maxWaiting {
		d.MoreWaiting = len(d.Waiting) - maxWaiting
		d.Waiting = d.Waiting[:maxWaiting]
	}
	if len(d.Upgrades) > maxUpgrades {
		d.MoreUpgrades = len(d.Upgrades) - maxUpgrades
		d.Upgrades = d.Upgrades[:maxUpgrades]
	}
	for _, p := range prev {
		if !now_[p.key()] {
			p.Where, _ = targetKind(p)
			d.Resolved = append(d.Resolved, p)
		}
	}
	sort.Slice(d.Resolved, func(i, j int) bool {
		a, b := d.Resolved[i], d.Resolved[j]
		if a.Where != b.Where {
			return a.Where < b.Where
		}
		return a.ID+a.Pkg < b.ID+b.Pkg
	})
	if b, err := os.ReadFile(o.Reports + "/coverage.txt"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			p := strings.SplitN(l, "\t", 3)
			if len(p) < 2 || (p[0] != "ok" && p[0] != "ERROR" && p[0] != "WARN") { // WARN: an export failed, the scan did not
				continue
			}
			c := rCoverage{Status: p[0], Target: p[1]}
			if len(p) == 3 {
				c.Detail = p[2]
			}
			d.Coverage = append(d.Coverage, c)
			if c.Status == "ERROR" {
				d.NotScanned = append(d.NotScanned, c)
			}
		}
	}
	if b, err := os.ReadFile(o.Reports + "/inventory.txt"); err == nil {
		d.Inventory = string(b)
		for _, l := range strings.Split(d.Inventory, "\n") {
			if v, ok := strings.CutPrefix(l, "trivy db: "); ok && len(v) >= 10 {
				d.TrivyDB = v[:10]
			}
		}
	}
	return d, true
}

// addUnique keeps a sorted list without duplicates or empty strings.
func addUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	i := sort.SearchStrings(list, v)
	if i < len(list) && list[i] == v {
		return list
	}
	return append(list[:i], append([]string{v}, list[i:]...)...)
}

func renderReport(o *Ops, w io.Writer, now time.Time) error {
	d, ok := buildReport(o, now)
	if !ok {
		return Fail(1, "no scan yet (ops-scan runs at %s)", o.Conf.Get("OPS_SCAN_TIME", "03:40"))
	}
	h := readHistory(o.Reports + "/history.jsonl")
	d.History = buildHistory(h)
	if d.History != nil {
		for i := range d.Targets {
			d.Targets[i].Spark = buildSpark(h, d.Targets[i].Name)
		}
	}
	return reportTmpl.Execute(w, d)
}
