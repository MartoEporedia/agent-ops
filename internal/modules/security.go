package modules

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	. "github.com/MartoEporedia/agent-ops/internal/ops"
	"github.com/MartoEporedia/agent-ops/internal/redact"
)

// Security: summaries of the nightly ops-scan (CVE, KEV, coverage, accepted risks),
// inventory, registry tags of running images.
func Security(o *Ops) {
	o.Register(Command{Name: "cve", Class: Read, Args: Opt, Help: "[CRITICAL|HIGH] [all]: last nightly scan, KEV, accepted risks", Run: cve})
	o.Register(Command{Name: "scan-errors", Class: Read, Args: None, Help: "coverage and trivy errors of the last scan", Run: func(o *Ops, _ []string) error {
		if b, err := os.ReadFile(o.Reports + "/coverage.txt"); err == nil {
			fmt.Fprint(o.Out, string(b))
		} else {
			fmt.Fprintln(o.Out, "coverage not recorded")
		}
		fmt.Fprintln(o.Out)
		if b, err := os.ReadFile(o.Reports + "/scan-errors.txt"); err == nil {
			fmt.Fprint(o.Out, redact.Lines(Tail(string(b), 100)))
		}
		return nil
	}})
	o.Register(Command{Name: "inventory", Class: Read, Args: None, Help: "software the scanners miss (kernel, packages, listening)", Run: func(o *Ops, _ []string) error {
		return catOr(o, o.Reports+"/inventory.txt", "no scan yet")
	}})
	o.Register(Command{Name: "html", Class: Read, Args: None, Help: "the last scan as a self-contained HTML page, on stdout", Run: func(o *Ops, _ []string) error {
		return renderReport(o, o.Out, time.Now())
	}})
	o.Register(Command{Name: "scan-summary", Class: Read, Args: None, Help: "the last scan as one JSON line (ops-scan appends it to history.jsonl)", Run: func(o *Ops, _ []string) error {
		return scanSummary(o)
	}})
	o.Register(Command{Name: "remediation", Class: Read, Args: Req, Help: "<package-or-target>: export fix candidates and coverage as JSON", Run: remediation})
	o.Register(Command{Name: "export", Class: Read, Args: None, Help: "scan, inventory, running containers and incidents as one JSON document (for Mission Control)", Run: export})
	o.Register(Command{Name: "upstream", Class: Read, Args: Req, Help: "<image>: newest registry tags of a running image", Run: upstream})
}

func catOr(o *Ops, path, msg string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(o.Out, msg)
		return nil
	}
	fmt.Fprint(o.Out, string(b))
	return nil
}

type finding struct {
	Where, ID, Pkg, Installed, Fixed, Severity string
}

type acceptRule struct{ cve, pkg, where, until string }

func loadAccepted(path string) []acceptRule {
	var rules []acceptRule
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	today := time.Now().Format("2006-01-02")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "#") || strings.TrimSpace(l) == "" {
			continue
		}
		p := strings.Split(l, "\t")
		if len(p) >= 4 && p[3] >= today {
			rules = append(rules, acceptRule{p[0], p[1], p[2], p[3]})
		}
	}
	return rules
}

func match(pat, s string) bool { ok, _ := filepath.Match(pat, s); return ok }

func cve(o *Ops, a []string) error {
	sev, all := Arg(a, 0, ""), Arg(a, 1, "")
	if (sev != "" && sev != "CRITICAL" && sev != "HIGH") || (all != "" && all != "all") || len(a) > 2 {
		return Bad()
	}
	lim := 300
	if all == "all" {
		lim = 100000
	}
	f := o.Reports + "/cve.jsonl"
	st, err := os.Stat(f)
	if err != nil || st.Size() == 0 {
		fmt.Fprintf(o.Out, "no scan yet (ops-scan runs at %s)\n", o.Conf.Get("OPS_SCAN_TIME", "03:40"))
		return nil
	}
	fmt.Fprintf(o.Out, "scan: %s\n", st.ModTime().Format("2006-01-02 15:04:05"))
	if b, err := os.ReadFile(o.Reports + "/coverage.txt"); err == nil && strings.Contains(string(b), "\nERROR") {
		fmt.Fprintln(o.Out, "WARNING: images NOT scanned last night (their lines come from the previous scan; details: ops scan-errors):")
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "ERROR") {
				fmt.Fprintln(o.Out, "  "+l)
			}
		}
	}
	kev := map[string]bool{}
	kevPath := o.Reports + "/kev.txt"
	kevSt, kevErr := os.Stat(kevPath)
	if b, err := os.ReadFile(kevPath); err == nil {
		for _, id := range strings.Fields(string(b)) {
			kev[id] = true
		}
	}
	rules := loadAccepted(o.Conf.Get("OPS_ACCEPTED", "/etc/ops/accepted-risks.tsv"))
	fh, _ := os.Open(f)
	defer fh.Close()
	rows := map[string]bool{}
	totals := map[string]int{}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var x struct{ Where, ID, Pkg, Installed, Fixed, Severity string }
		if json.Unmarshal(sc.Bytes(), &x) != nil {
			continue
		}
		totals[x.Severity]++
		if sev != "" && x.Severity != sev {
			continue
		}
		fix := "no fix"
		if x.Fixed != "" {
			fix = "fix " + x.Fixed
		}
		rows[strings.Join([]string{x.Severity, x.ID, x.Pkg, x.Installed, fix, x.Where}, "\t")] = true
	}
	var lines []string
	for r := range rows {
		lines = append(lines, r)
	}
	sort.Slice(lines, func(i, j int) bool { // sort -k1,1 -k2,2 (then whole line)
		a, b := strings.SplitN(lines[i], "\t", 3), strings.SplitN(lines[j], "\t", 3)
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		if a[1] != b[1] {
			return a[1] < b[1]
		}
		return lines[i] < lines[j]
	})
	for i, l := range lines {
		if i >= lim {
			break
		}
		c := strings.Split(l, "\t")
		k := ""
		if kev[c[1]] {
			k = "KEV"
		}
		out := l + "\t" + k
		for _, r := range rules {
			if (r.cve == "*" || r.cve == c[1]) && match(r.pkg, c[2]) && match(r.where, c[5]) {
				out += "\taccepted until " + r.until
				break
			}
		}
		fmt.Fprintln(o.Out, out)
	}
	fmt.Fprintln(o.Out, "\ntotals:")
	var sevs []string
	for s := range totals {
		sevs = append(sevs, s)
	}
	sort.Strings(sevs)
	for _, s := range sevs {
		fmt.Fprintf(o.Out, "%7d %s\n", totals[s], s)
	}
	if kevErr == nil && kevSt.Size() > 0 {
		fmt.Fprintf(o.Out, "KEV = in the CISA catalog of exploited CVEs (updated %s)\n", kevSt.ModTime().Format("2006-01-02"))
	} else {
		fmt.Fprintln(o.Out, "CISA KEV catalog unavailable: KEV column empty")
	}
	return nil
}

var (
	reTag    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}$`)
	reDigest = regexp.MustCompile(`sha256:[0-9a-f]{64}`)
)

func upstream(o *Ops, a []string) error {
	img := a[0]
	running, _ := Output(false, "docker", "ps", "--format", "{{.ID}} {{.Image}}")
	cid := ""
	for _, l := range strings.Split(running, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == img {
			cid = f[0]
			break
		}
	}
	if cid == "" {
		return Fail(2, "image not running: %s (see: ops ps)", img)
	}
	ref, tag := img, "latest"
	if last := ref[strings.LastIndex(ref, "/")+1:]; strings.Contains(last, ":") {
		i := strings.LastIndex(ref, ":")
		ref, tag = ref[:i], ref[i+1:]
	}
	own := o.Conf.Get("OPS_OWN_REGISTRY", "")
	if own != "" && strings.HasPrefix(ref+"/", own) {
		fmt.Fprintf(o.Out, "image built by your own CI (%s): the fix goes in its repository (Dockerfile/dependencies)\n", own)
		return nil
	}
	reg, repo := "hub", ref
	switch {
	case strings.HasPrefix(ref, "ghcr.io/"):
		reg, repo = "ghcr", strings.TrimPrefix(ref, "ghcr.io/")
	case strings.HasPrefix(ref, "docker.io/"):
		repo = strings.TrimPrefix(ref, "docker.io/")
		if !strings.Contains(repo, "/") {
			repo = "library/" + repo
		}
	case strings.Count(ref, "/") >= 2:
		fmt.Fprintf(o.Out, "registry not supported: %s\n", ref)
		return nil
	case !strings.Contains(ref, "/"):
		repo = "library/" + ref
	}
	id, _ := Output(false, "docker", "inspect", "-f", "{{.Image}}", cid)
	cfg, _ := Output(false, "docker", "inspect", "-f", "{{.Config.Image}}", cid)
	id = strings.TrimSpace(id)
	digest := reDigest.FindString(cfg)
	if digest == "" {
		rd, _ := Output(false, "docker", "image", "inspect", id, "-f", "{{range .RepoDigests}}{{.}} {{end}}")
		digest = reDigest.FindString(rd)
	}
	created, _ := Output(false, "docker", "image", "inspect", id, "-f", "{{.Created}}")
	if len(created) > 10 {
		created = created[:10]
	}
	shown := digest
	if shown == "" {
		shown = "unknown"
	}
	fmt.Fprintf(o.Out, "running: %s (created %s, digest %s)\n", img, strings.TrimSpace(created), shown)
	client := &http.Client{Timeout: 20 * time.Second}
	get := func(url, bearer string) ([]byte, error) {
		req, _ := http.NewRequest("GET", url, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	}
	if reg == "hub" {
		b, err := get("https://hub.docker.com/v2/repositories/"+repo+"/tags?page_size=25&ordering=last_updated", "")
		if err != nil {
			if strings.HasPrefix(repo, "library/") {
				fmt.Fprintln(o.Out, "no Docker Hub repository: probably a locally built image (the fix goes in its Dockerfile)")
			} else {
				fmt.Fprintln(o.Out, "Docker Hub unreachable or repository not found")
			}
			return nil
		}
		var r struct {
			Results []struct{ Name, LastUpdated, Digest string } `json:"results"`
		}
		json.Unmarshal(b, &r)
		var raw struct {
			Results []map[string]any `json:"results"`
		}
		json.Unmarshal(b, &raw)
		fmt.Fprintln(o.Out, "newest tags (name, updated, digest):")
		n := 0
		for _, t := range raw.Results {
			name, _ := t["name"].(string)
			upd, _ := t["last_updated"].(string)
			dg, _ := t["digest"].(string)
			if !reTag.MatchString(name) {
				continue
			}
			mark := ""
			if name == tag {
				switch {
				case digest == "":
					mark = "<- tag in use"
				case dg == digest:
					mark = "<- in use, same"
				default:
					mark = "<- in use, CONTENT CHANGED upstream"
				}
			}
			fmt.Fprintf(o.Out, "%s\t%s\t%s\t%s\n", name, cut(upd, 10), cut(dg, 19), mark)
			n++
		}
		if n == 0 {
			fmt.Fprintln(o.Out, "no tags")
		}
		return nil
	}
	tb, err := get("https://ghcr.io/token?scope=repository:"+repo+":pull", "")
	if err != nil {
		fmt.Fprintln(o.Out, "ghcr unreachable")
		return nil
	}
	var tok struct{ Token string }
	json.Unmarshal(tb, &tok)
	b, err := get("https://ghcr.io/v2/"+repo+"/tags/list?n=1000", tok.Token)
	if err != nil {
		fmt.Fprintln(o.Out, "no tags")
		return nil
	}
	var tl struct{ Tags []string }
	json.Unmarshal(b, &tl)
	var tags []string
	for _, t := range tl.Tags {
		if reTag.MatchString(t) {
			tags = append(tags, t)
		}
	}
	sort.Strings(tags)
	if len(tags) > 25 {
		tags = tags[len(tags)-25:]
	}
	fmt.Fprintln(o.Out, strings.Join(tags, "\n"))
	return nil
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
