package modules

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	. "github.com/MartoEporedia/agent-ops/internal/ops"
)

// History: ops-scan appends `ops scan-summary` (one JSON line per scan) to history.jsonl;
// `ops html` draws it. The charts are SVG computed here (numbers only) and written by the
// template, so the page still runs no script.

type hPoint struct {
	T          time.Time         `json:"t"`
	Critical   int               `json:"critical"`
	High       int               `json:"high"`
	KEV        int               `json:"kev"`
	Fixable    int               `json:"fixable"`
	Accepted   int               `json:"accepted"`
	New        int               `json:"new"`
	Resolved   int               `json:"resolved"`
	Checked    int               `json:"checked"` // successful coverage entries, excluding exports
	NotScanned int               `json:"not_scanned"`
	Targets    map[string][2]int `json:"targets"` // name → [critical, high]
}

func summaryOf(d reportData, t time.Time) hPoint {
	p := hPoint{T: t.UTC().Truncate(time.Second), Critical: d.Critical, High: d.High, KEV: d.KEV,
		Fixable: d.Fixable, Accepted: d.Accepted, New: d.New, Resolved: len(d.Resolved),
		NotScanned: len(d.NotScanned), Targets: map[string][2]int{}}
	for _, c := range d.Coverage {
		if c.Status == "ok" && !strings.HasPrefix(c.Target, "export:") {
			p.Checked++
		}
	}
	for _, t := range d.Targets {
		p.Targets[t.Name] = [2]int{t.Critical, t.High}
	}
	return p
}

// scanSummary prints the summary of the last scan as one JSON line (for history.jsonl).
func scanSummary(o *Ops) error {
	d, ok := buildReport(o, time.Now())
	if !ok {
		return Fail(1, "no scan yet")
	}
	t := time.Now()
	if st, err := os.Stat(o.Reports + "/cve.jsonl"); err == nil {
		t = st.ModTime()
	}
	b, err := json.Marshal(summaryOf(d, t))
	if err != nil {
		return err
	}
	fmt.Fprintln(o.Out, string(b))
	return nil
}

const historyMax = 400 // about a year of nightly scans

func readHistory(path string) []hPoint {
	fh, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer fh.Close()
	byT := map[int64]hPoint{}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 4<<20), 4<<20)
	for sc.Scan() {
		var p hPoint
		if json.Unmarshal(sc.Bytes(), &p) != nil || p.T.IsZero() {
			continue
		}
		byT[p.T.Unix()] = p // the same scan summarized twice: the last one wins
	}
	var out []hPoint
	for _, p := range byT {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T.Before(out[j].T) })
	if len(out) > historyMax {
		out = out[len(out)-historyMax:]
	}
	return out
}

// ---------- chart geometry (all numbers; the template draws) ----------

type cPoint struct {
	X, Y, HitX, HitW float64 // the hit strip runs between the midpoints to the neighbours
	Tip              string
}

// hitStrips: every point (or bar) answers hover over the whole band up to halfway to its neighbours.
func hitStrips(xs []float64, left, right float64) (hx, hw []float64) {
	for i, x := range xs {
		a, b := left, right
		if i > 0 {
			a = (xs[i-1] + x) / 2
		}
		if i < len(xs)-1 {
			b = (x + xs[i+1]) / 2
		}
		hx, hw = append(hx, a), append(hw, math.Max(1, b-a))
	}
	return
}

type cGrid struct {
	Y     float64
	Label string
}

type cXLabel struct {
	X      float64
	Label  string
	Anchor string
}

type lineChart struct {
	ID, Title, Desc string
	W, H, L, R      float64
	Path            string
	Points          []cPoint
	Last            cPoint
	LastValue       int
	Grid            []cGrid
	XLabels         []cXLabel
}

type cBar struct {
	Up, Down, Tip string
	HitX, HitW    float64
}

const barScans = 60 // bars thinner than this stop being readable at chart width

type barChart struct {
	ID, Title, Desc string
	W, H, L, R      float64
	Zero            float64
	Bars            []cBar
	Grid            []cGrid
	XLabels         []cXLabel
}

type sparkline struct {
	Path  string
	Last  cPoint
	Label string
}

type historyView struct {
	Lines   []lineChart
	Changes barChart
	Rows    []hPoint // newest first, for the table view
	Since   string
}

const (
	chartW, chartH         = 480.0, 170.0
	padL, padR, padT, padB = 34.0, 34.0, 12.0, 24.0
	sparkW, sparkH         = 96.0, 24.0
)

// niceMax: the smallest 1, 2 or 5 × 10^k not below v (at least 1).
func niceMax(v int) int {
	if v <= 1 {
		return 1
	}
	p := math.Pow(10, math.Floor(math.Log10(float64(v))))
	for _, m := range []float64{1, 2, 5, 10} {
		if m*p >= float64(v) {
			return int(m * p)
		}
	}
	return int(10 * p)
}

func f1(v float64) string { return fmt.Sprintf("%.1f", v) }

func xScale(h []hPoint, left, right float64) func(time.Time) float64 {
	t0, t1 := h[0].T, h[len(h)-1].T
	span := t1.Sub(t0).Seconds()
	return func(t time.Time) float64 {
		if span <= 0 {
			return (left + right) / 2
		}
		return left + t.Sub(t0).Seconds()/span*(right-left)
	}
}

func xLabels(h []hPoint, x func(time.Time) float64) []cXLabel {
	first, last := h[0].T, h[len(h)-1].T
	out := []cXLabel{{X: x(first), Label: first.Format("Jan 2"), Anchor: "start"}}
	if last.Sub(first) > 36*time.Hour {
		out = append(out, cXLabel{X: x(last), Label: last.Format("Jan 2"), Anchor: "end"})
	}
	return out
}

func buildLine(id, title, unit string, h []hPoint, val func(hPoint) int) lineChart {
	c := lineChart{ID: id, Title: title, W: chartW, H: chartH, L: padL, R: chartW - padR}
	max := 0
	for _, p := range h {
		if v := val(p); v > max {
			max = v
		}
	}
	top := niceMax(max)
	x := xScale(h, padL, chartW-padR)
	y := func(v int) float64 { return padT + (1-float64(v)/float64(top))*(chartH-padT-padB) }
	for _, g := range []int{0, top / 2, top} {
		if g == top/2 && (top < 2 || top%2 != 0) {
			continue
		}
		c.Grid = append(c.Grid, cGrid{Y: y(g), Label: fmt.Sprint(g)})
	}
	c.XLabels = xLabels(h, x)
	path := ""
	for i, p := range h {
		pt := cPoint{X: x(p.T), Y: y(val(p)), Tip: fmt.Sprintf("%s: %d %s", p.T.Format("2006-01-02"), val(p), unit)}
		c.Points = append(c.Points, pt)
		if i == 0 {
			path += "M" + f1(pt.X) + " " + f1(pt.Y)
		} else {
			path += " L" + f1(pt.X) + " " + f1(pt.Y)
		}
	}
	c.Path = path
	xs := make([]float64, len(c.Points))
	for i, p := range c.Points {
		xs[i] = p.X
	}
	hx, hw := hitStrips(xs, padL, chartW-padR)
	for i := range c.Points {
		c.Points[i].HitX, c.Points[i].HitW = hx[i], hw[i]
	}
	c.Last = c.Points[len(c.Points)-1]
	c.LastValue = val(h[len(h)-1])
	c.Desc = fmt.Sprintf("%s over %d scans, from %d on %s to %d on %s; highest %d.", title, len(h),
		val(h[0]), h[0].T.Format("2006-01-02"), c.LastValue, h[len(h)-1].T.Format("2006-01-02"), max)
	return c
}

// colPath: a column from the zero line, 4px rounded at the data end, square at the baseline.
func colPath(x, w, zero, end float64) string {
	hgt := math.Abs(zero - end)
	if hgt < 0.5 {
		return ""
	}
	r := math.Min(4, math.Min(w/2, hgt))
	if end < zero { // up
		return fmt.Sprintf("M%s %s V%s Q%s %s %s %s H%s Q%s %s %s %s V%s Z",
			f1(x), f1(zero), f1(end+r), f1(x), f1(end), f1(x+r), f1(end), f1(x+w-r), f1(x+w), f1(end), f1(x+w), f1(end+r), f1(zero))
	}
	return fmt.Sprintf("M%s %s V%s Q%s %s %s %s H%s Q%s %s %s %s V%s Z",
		f1(x), f1(zero), f1(end-r), f1(x), f1(end), f1(x+r), f1(end), f1(x+w-r), f1(x+w), f1(end), f1(x+w), f1(end-r), f1(zero))
}

func buildChanges(h []hPoint) barChart {
	if len(h) > barScans {
		h = h[len(h)-barScans:]
	}
	c := barChart{ID: "h-changes", Title: "New and resolved", W: chartW, H: chartH, L: padL, R: chartW - padR}
	max, totalNew, totalRes := 0, 0, 0
	for _, p := range h {
		max = int(math.Max(float64(max), math.Max(float64(p.New), float64(p.Resolved))))
		totalNew += p.New
		totalRes += p.Resolved
	}
	top := niceMax(max)
	half := (chartH - padT - padB) / 2
	c.Zero = padT + half
	y := func(v int) float64 { return c.Zero - float64(v)/float64(top)*half }
	c.Grid = []cGrid{{Y: y(top), Label: fmt.Sprint(top)}, {Y: c.Zero, Label: "0"}, {Y: y(-top), Label: fmt.Sprint(top)}}
	// bars sit on their scan's date; the narrowest gap sets the width, with 2px of surface between neighbours
	plot := chartW - padL - padR
	span := math.Max(1, h[len(h)-1].T.Sub(h[0].T).Seconds())
	spacing := plot
	for i := 1; i < len(h); i++ {
		spacing = math.Min(spacing, h[i].T.Sub(h[i-1].T).Seconds()/span*plot)
	}
	w := math.Max(1, math.Min(24, spacing-2))
	x := xScale(h, padL+w/2, chartW-padR-w/2)
	c.XLabels = xLabels(h, x)
	xs := make([]float64, len(h))
	for i, p := range h {
		xs[i] = x(p.T)
	}
	hx, hw := hitStrips(xs, padL, chartW-padR)
	for i, p := range h {
		c.Bars = append(c.Bars, cBar{
			Up: colPath(xs[i]-w/2, w, c.Zero, y(p.New)), Down: colPath(xs[i]-w/2, w, c.Zero, y(-p.Resolved)),
			Tip:  fmt.Sprintf("%s: %d new, %d resolved", p.T.Format("2006-01-02"), p.New, p.Resolved),
			HitX: hx[i], HitW: hw[i],
		})
	}
	c.Desc = fmt.Sprintf("New findings (up) and resolved findings (down) in the last %d scans: %d new and %d resolved in total.", len(h), totalNew, totalRes)
	return c
}

func buildSpark(h []hPoint, target string) *sparkline {
	if len(h) > 30 {
		h = h[len(h)-30:]
	}
	if len(h) < 2 {
		return nil
	}
	vals := make([]int, len(h))
	max := 0
	for i, p := range h {
		v := p.Targets[target]
		vals[i] = v[0] + v[1]
		if vals[i] > max {
			max = vals[i]
		}
	}
	top := float64(niceMax(max))
	s := &sparkline{}
	for i, v := range vals {
		px := 4 + float64(i)/float64(len(vals)-1)*(sparkW-8)
		py := 4 + (1-float64(v)/top)*(sparkH-8)
		if i == 0 {
			s.Path = "M" + f1(px) + " " + f1(py)
		} else {
			s.Path += " L" + f1(px) + " " + f1(py)
		}
		s.Last = cPoint{X: px, Y: py}
	}
	s.Label = fmt.Sprintf("Critical and high in the last %d scans: from %d to %d", len(vals), vals[0], vals[len(vals)-1])
	return s
}

func buildHistory(h []hPoint) *historyView {
	if len(h) < 2 {
		return nil
	}
	v := &historyView{Since: h[0].T.Format("2006-01-02")}
	v.Lines = []lineChart{
		buildLine("h-critical", "Critical", "critical", h, func(p hPoint) int { return p.Critical }),
		buildLine("h-high", "High", "high", h, func(p hPoint) int { return p.High }),
		buildLine("h-kev", "Known exploited (KEV)", "known exploited", h, func(p hPoint) int { return p.KEV }),
	}
	v.Changes = buildChanges(h)
	for i := len(h) - 1; i >= 0; i-- {
		v.Rows = append(v.Rows, h[i])
	}
	return v
}
