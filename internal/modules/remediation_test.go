package modules

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRemediationFiltersCandidatesAndIncludesCoverage(t *testing.T) {
	o := reportOps(t, map[string]string{
		"cve.jsonl":    fCrit + "\n" + fHigh + "\n",
		"coverage.txt": "ERROR\tregistry:ecr\tdenied\n",
	})
	var out bytes.Buffer
	o.Out = &out
	if err := remediation(o, []string{"ghcr.io/acme/web:2.0"}); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Coverage   []rCoverage
		Candidates []remediationCandidate
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].Package != "openssl" || result.Candidates[0].Fixed != "3.0.2" {
		t.Fatalf("unexpected candidates: %+v", result.Candidates)
	}
	if len(result.Coverage) != 1 || result.Coverage[0].Status != "ERROR" {
		t.Fatalf("unexpected coverage: %+v", result.Coverage)
	}
}
