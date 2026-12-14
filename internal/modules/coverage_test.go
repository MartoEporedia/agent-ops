package modules

import (
	"testing"
	"time"
)

func TestSummaryCoverage(t *testing.T) {
	failed := rCoverage{Status: "ERROR", Target: "image"}
	p := summaryOf(reportData{Coverage: []rCoverage{
		{Status: "ok", Target: "host"}, failed, {Status: "ok", Target: "export:dtrack"},
		{Status: "WARN", Target: "export:other"},
	}, NotScanned: []rCoverage{failed}}, time.Now())
	if p.Checked != 1 || p.NotScanned != 1 {
		t.Fatalf("coverage: %+v", p)
	}
}
