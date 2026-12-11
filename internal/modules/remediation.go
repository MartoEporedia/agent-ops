package modules

import (
	"encoding/json"
	"strings"
	"time"

	. "github.com/MartoEporedia/agent-ops/internal/ops"
)

type remediationCandidate struct {
	Target    string   `json:"target"`
	Kind      string   `json:"kind"`
	Package   string   `json:"package"`
	Binaries  []string `json:"binaries"`
	Ecosystem string   `json:"ecosystem"`
	Advisory  string   `json:"advisory"`
	Severity  string   `json:"severity"`
	KEV       bool     `json:"kev"`
	Installed string   `json:"installed"`
	Fixed     string   `json:"fixed"`
	Review    string   `json:"review"`
}

func remediation(o *Ops, args []string) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		return Fail(2, "usage: ops remediation <package-or-target>")
	}
	report, ok := buildReport(o, time.Now())
	if !ok {
		return Fail(1, "no scan available")
	}

	query := args[0]
	result := struct {
		Scan       string                 `json:"scan"`
		Query      string                 `json:"query"`
		Coverage   []rCoverage            `json:"coverage"`
		Candidates []remediationCandidate `json:"candidates"`
	}{report.Scan, query, report.Coverage, []remediationCandidate{}}
	for _, target := range report.Targets {
		for _, finding := range target.Findings {
			if finding.Fixed == "" || finding.Accepted != "" || finding.BuildOnly {
				continue
			}
			match := strings.EqualFold(query, finding.Pkg) || query == target.Name
			for _, binary := range finding.Bins {
				match = match || strings.EqualFold(query, binary)
			}
			if !match {
				continue
			}

			review := "Confirm the owning build or upstream release, test the update and rescan the resulting artifact."
			switch {
			case finding.Class == "lang-pkgs":
				review = "Locate the dependency manifest, lockfile or bundled binary, then test and rescan the rebuilt artifact."
			case target.Kind == "host":
				review = "Confirm which host environment owns this package, then verify the installed version and rescan."
			case finding.Class == "os-pkgs":
				review = "Check the image base or upstream release for the vendor fix, then test and rescan the new image digest."
			}

			result.Candidates = append(result.Candidates, remediationCandidate{
				Target: target.Name, Kind: target.Kind, Package: finding.Pkg, Binaries: finding.Bins,
				Ecosystem: finding.Type, Advisory: finding.ID, Severity: finding.Severity, KEV: finding.KEV,
				Installed: finding.Installed, Fixed: finding.Fixed, Review: review,
			})
		}
	}
	encoder := json.NewEncoder(o.Out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}
