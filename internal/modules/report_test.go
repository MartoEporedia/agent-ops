package modules

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MartoEporedia/agent-ops/internal/ops"
	"github.com/MartoEporedia/agent-ops/internal/opsconf"
)

func reportOps(t *testing.T, files map[string]string) *ops.Ops {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	conf := opsconf.Conf{"OPS_REPORTS": dir, "OPS_ACCEPTED": filepath.Join(dir, "accepted.tsv")}
	return ops.New(conf, "")
}

func render(t *testing.T, o *ops.Ops) string {
	t.Helper()
	var b bytes.Buffer
	if err := renderReport(o, &b, time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const (
	fCrit = `{"where":"image:ghcr.io/acme/web:2.0","id":"CVE-2026-0001","pkg":"openssl","installed":"3.0.1","fixed":"3.0.2","severity":"CRITICAL","title":"overflow","src":"registry:ghcr"}`
	fHigh = `{"where":"image:ghcr.io/acme/web:2.0","id":"CVE-2026-0002","pkg":"zlib","installed":"1","fixed":"","severity":"HIGH","title":"zlib bug","src":"registry:ghcr"}`
	fHost = `{"where":"host:ubuntu 24.04","id":"CVE-2026-0003","pkg":"linux","installed":"6.8","fixed":"6.9","severity":"HIGH","title":"kernel"}`
	fOld  = `{"where":"host:ubuntu 24.04","id":"CVE-2025-9999","pkg":"sudo","installed":"1","fixed":"2","severity":"CRITICAL","title":"gone"}`
	fEvil = `{"where":"image:evil/<img src=x onerror=alert(1)>:1","id":"javascript:alert(1)","pkg":"<b>p</b>","installed":"1","fixed":"","severity":"HIGH\" onmouseover=\"x","title":"</table><script>alert(1)</script>"}`
)

func TestReportCountsKEVNewResolvedAccepted(t *testing.T) {
	o := reportOps(t, map[string]string{
		"cve.jsonl":      fCrit + "\n" + fHigh + "\n" + fHost + "\n",
		"cve.prev.jsonl": fHigh + "\n" + fOld + "\n",
		"kev.txt":        "CVE-2026-0001\n",
		"coverage.txt":   "scan: x\nok\tregistry:ghcr\t1 images\nok\tghcr.io/acme/web:2.0\nERROR\tghcr.io/acme/api:1\tMANIFEST_UNKNOWN\n",
		"inventory.txt":  "scan: x\ntrivy db: 2026-12-10T07:07:18Z\n",
		"accepted.tsv":   "CVE-2026-0003\tlinux\thost:*\t2099-01-01\n",
	})
	d, ok := buildReport(o, time.Now())
	if !ok {
		t.Fatal("no report")
	}
	if d.Critical != 1 || d.High != 1 || d.KEV != 1 || d.Fixable != 1 || d.Accepted != 1 {
		t.Fatalf("counts: crit %d high %d kev %d fix %d acc %d", d.Critical, d.High, d.KEV, d.Fixable, d.Accepted)
	}
	if d.New != 1 { // CVE-0001 is new; CVE-0003 is new but accepted, so not counted
		t.Fatalf("new = %d", d.New)
	}
	if len(d.Resolved) != 1 || d.Resolved[0].ID != "CVE-2025-9999" {
		t.Fatalf("resolved = %+v", d.Resolved)
	}
	if len(d.NotScanned) != 1 || d.NotScanned[0].Target != "ghcr.io/acme/api:1" {
		t.Fatalf("not scanned = %+v", d.NotScanned)
	}
	if d.TrivyDB != "2026-12-10" {
		t.Fatalf("trivy db = %q", d.TrivyDB)
	}
	if d.Targets[0].Name != "ghcr.io/acme/web:2.0" || d.Targets[0].Kind != "ghcr" {
		t.Fatalf("first target = %+v (the one with KEV must come first)", d.Targets[0])
	}
	if f := d.Targets[0].Findings[0]; f.ID != "CVE-2026-0001" || !f.KEV || !f.New {
		t.Fatalf("first finding = %+v", f)
	}
	if len(d.Top) != 1 || d.Top[0].ID != "CVE-2026-0001" {
		t.Fatalf("fix first = %+v", d.Top)
	}
	// one row per vulnerability, whatever the number of packages and targets
	o2 := reportOps(t, map[string]string{"cve.jsonl": strings.Join([]string{
		`{"where":"image:a:1","id":"CVE-2022-48174","pkg":"busybox","installed":"1","fixed":"1.36.1-r1","severity":"CRITICAL"}`,
		`{"where":"image:a:1","id":"CVE-2022-48174","pkg":"ssl_client","installed":"1","fixed":"1.36.1-r1","severity":"CRITICAL"}`,
		`{"where":"image:b:2","id":"CVE-2022-48174","pkg":"busybox","installed":"1","fixed":"1.36.1-r1","severity":"CRITICAL"}`,
	}, "\n")})
	d2, _ := buildReport(o2, time.Now())
	if len(d2.Top) != 1 || strings.Join(d2.Top[0].Pkgs, ",") != "busybox,ssl_client" ||
		strings.Join(d2.Top[0].Targets, ",") != "a:1,b:2" || strings.Join(d2.Top[0].Fixed, ",") != "1.36.1-r1" {
		t.Fatalf("fix first grouping = %+v", d2.Top)
	}
	html := render(t, o)
	for _, want := range []string{
		`href="https://nvd.nist.gov/vuln/detail/CVE-2026-0001"`,
		"Not scanned in the last run", "MANIFEST_UNKNOWN",
		"accepted until 2099-01-01", "Resolved since the previous scan", "CVE-2025-9999",
		"<details open>",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestReportEscapesScannerOutput(t *testing.T) {
	o := reportOps(t, map[string]string{"cve.jsonl": fEvil + "\n"})
	html := render(t, o)
	for _, bad := range []string{"<script>alert", "<img src=x", "<b>p</b>", `href="javascript:`, `" onmouseover="`} {
		if strings.Contains(html, bad) {
			t.Errorf("unescaped %q in the page", bad)
		}
	}
	if strings.Contains(html, "<script") {
		t.Error("the page must contain no script element")
	}
	if !strings.Contains(html, "default-src 'none'") {
		t.Error("CSP missing")
	}
}

func TestReportNoPreviousScanNoDiff(t *testing.T) {
	o := reportOps(t, map[string]string{"cve.jsonl": fCrit + "\n"})
	d, _ := buildReport(o, time.Now())
	if d.HasPrev || d.New != 0 || len(d.Resolved) != 0 {
		t.Fatalf("without cve.prev.jsonl nothing is new or resolved: %+v", d)
	}
	if strings.Contains(render(t, o), `id="resolved"`) {
		t.Error("no resolved section without a previous scan")
	}
}

func TestReportEmptyScanAndNoScan(t *testing.T) {
	o := reportOps(t, map[string]string{"cve.jsonl": "", "coverage.txt": "scan: x\nok\thost\n"})
	if html := render(t, o); !strings.Contains(html, "No HIGH or CRITICAL findings.") {
		t.Error("an empty scan is a clean report")
	}
	o = reportOps(t, nil)
	if err := renderReport(o, &bytes.Buffer{}, time.Now()); err == nil {
		t.Error("no cve.jsonl: error, not an empty page")
	}
}

func TestAdvisoryURL(t *testing.T) {
	for id, want := range map[string]string{
		"CVE-2024-6119":       "https://nvd.nist.gov/vuln/detail/CVE-2024-6119",
		"GHSA-9wx4-h78v-vm56": "https://github.com/advisories/GHSA-9wx4-h78v-vm56",
		"CVE-2024-6119/../x":  "",
		"javascript:alert(1)": "",
		"DLA-1234-1":          "",
	} {
		if got := advisoryURL(id); got != want {
			t.Errorf("%s → %q, want %q", id, got, want)
		}
	}
}
