package modules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func hLine(day, crit, high int, targets string) string {
	return fmt.Sprintf(`{"t":"2026-11-%02dT03:40:00Z","critical":%d,"high":%d,"kev":0,"new":%d,"resolved":1,"targets":{%s}}`, day, crit, high, day%3, targets)
}

func TestScanSummaryIsTheReportInOneLine(t *testing.T) {
	o := reportOps(t, map[string]string{
		"cve.jsonl":      fCrit + "\n" + fHigh + "\n" + fHost + "\n",
		"cve.prev.jsonl": fOld + "\n" + fHost + "\n",
		"coverage.txt":   "ok\thost\nERROR\tregistry:ecr\tdenied\n",
	})
	var b bytes.Buffer
	o.Out = &b
	if err := scanSummary(o); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("want one line, got %q", b.String())
	}
	var p hPoint
	if err := json.Unmarshal(b.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Critical != 1 || p.High != 2 || p.New != 2 || p.Resolved != 1 || p.NotScanned != 1 || p.T.IsZero() {
		t.Fatalf("summary %+v", p)
	}
	if got := p.Targets["ghcr.io/acme/web:2.0"]; got != [2]int{1, 1} {
		t.Fatalf("per-target counts %v (targets %v)", got, p.Targets)
	}
	if err := scanSummary(reportOps(t, nil)); err == nil {
		t.Fatal("no scan must be an error, not an empty summary")
	}
}

func TestReadHistorySortsDedupsAndSkipsJunk(t *testing.T) {
	o := reportOps(t, map[string]string{"history.jsonl": strings.Join([]string{
		hLine(3, 1, 1, ""), "not json", `{"critical":5}`, hLine(1, 9, 9, ""), hLine(3, 2, 2, ""), hLine(2, 3, 3, ""),
	}, "\n")})
	h := readHistory(o.Reports + "/history.jsonl")
	if len(h) != 3 || h[0].T.Day() != 1 || h[2].T.Day() != 3 {
		t.Fatalf("history %+v", h)
	}
	if h[2].Critical != 2 {
		t.Fatalf("the same scan twice: the last line wins, got %d", h[2].Critical)
	}
	var many []string
	for i := 0; i < historyMax+20; i++ {
		many = append(many, fmt.Sprintf(`{"t":"%s","critical":%d}`, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, i).Format(time.RFC3339), i))
	}
	o = reportOps(t, map[string]string{"history.jsonl": strings.Join(many, "\n")})
	h = readHistory(o.Reports + "/history.jsonl")
	if len(h) != historyMax || h[len(h)-1].Critical != historyMax+19 {
		t.Fatalf("want the newest %d, got %d ending at %d", historyMax, len(h), h[len(h)-1].Critical)
	}
}

func TestReportHistoryNeedsTwoScans(t *testing.T) {
	o := reportOps(t, map[string]string{"cve.jsonl": fCrit + "\n", "history.jsonl": hLine(1, 1, 1, "") + "\n"})
	if out := render(t, o); strings.Contains(out, `id="history"`) || strings.Contains(out, "<svg") {
		t.Fatal("one scan is no history: no section, no sparkline")
	}
}

func TestReportDrawsHistory(t *testing.T) {
	o := reportOps(t, map[string]string{
		"cve.jsonl": fCrit + "\n" + fHigh + "\n",
		"history.jsonl": hLine(1, 4, 10, `"ghcr.io/acme/web:2.0":[3,5]`) + "\n" + hLine(2, 0, 7, `"ghcr.io/acme/web:2.0":[1,1]`) + "\n" +
			hLine(4, 2, 30, `"ghcr.io/acme/web:2.0":[1,1]`) + "\n",
	})
	out := render(t, o)
	for _, want := range []string{
		`<a href="#history">History</a>`,
		`aria-labelledby="h-critical-t h-critical-d"`,
		"Critical over 3 scans, from 4 on 2026-11-01 to 2 on 2026-11-04; highest 4.",
		"<title>2026-11-02: 7 high</title>",
		"<title>2026-11-04: 1 new, 1 resolved</title>",
		`>New (up)<`,
		`aria-label="Critical and high in the last 3 scans: from 8 to 2"`,
		`<span class="mono">2026-11-04 03:40</span></td><td>2</td><td>30</td>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, "<script") {
		t.Fatal("the page must stay script-free")
	}
}

func TestHistoryGeometry(t *testing.T) {
	for v, want := range map[int]int{0: 1, 1: 1, 3: 5, 7: 10, 12: 20, 21: 50, 100: 100, 101: 200} {
		if got := niceMax(v); got != want {
			t.Errorf("niceMax(%d) = %d, want %d", v, got, want)
		}
	}
	h := readHistory(reportOps(t, map[string]string{"history.jsonl": hLine(1, 0, 10, "") + "\n" + hLine(5, 0, 5, "") + "\n" + hLine(9, 0, 0, "")}).Reports + "/history.jsonl")
	c := buildLine("x", "High", "high", h, func(p hPoint) int { return p.High })
	if c.Points[0].X != padL || c.Points[2].X != chartW-padR || c.Points[1].X != (padL+chartW-padR)/2 {
		t.Errorf("x follows time: %+v", c.Points)
	}
	if c.Points[0].Y != padT || c.Points[2].Y != chartH-padB {
		t.Errorf("y: max at the top, zero at the bottom: %+v", c.Points)
	}
	if c.Points[0].HitX != padL || c.Points[1].HitX+c.Points[1].HitW != c.Points[2].HitX {
		t.Errorf("hit strips must tile the plot: %+v", c.Points)
	}
	up, down := colPath(10, 8, 100, 60), colPath(10, 8, 100, 140)
	if !strings.HasPrefix(up, "M10.0 100.0 V64.0") || !strings.HasPrefix(down, "M10.0 100.0 V136.0") {
		t.Errorf("columns start square at the baseline and round 4px at the data end: %q %q", up, down)
	}
	if colPath(10, 8, 100, 100) != "" {
		t.Error("a zero column draws nothing")
	}
}

func TestReportExportWarningIsNotAScanError(t *testing.T) {
	o := reportOps(t, map[string]string{
		"cve.jsonl":    fCrit + "\n",
		"coverage.txt": "scan: x\nok\tregistry:ecr\t1 images\nWARN\texport:dtrack\t0 uploaded, 0 unchanged, 1 failed: 401\n",
	})
	d, _ := buildReport(o, time.Now())
	if len(d.NotScanned) != 0 || len(d.Coverage) != 2 {
		t.Fatalf("not scanned %v, coverage %v", d.NotScanned, d.Coverage)
	}
	out := render(t, o)
	if !strings.Contains(out, `<span class="badge warnb">warning</span></td><td class="mono">export:dtrack</td>`) || strings.Contains(out, `id="not-scanned"`) {
		t.Fatal("an export warning shows in coverage, never as an image not scanned")
	}
}
