package modules

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const exportInventoryTxt = "scan: 2026-12-10T03:40:00Z\ntargets: host images registries\nkernel: 6.8.0-49-generic\n" +
	"os: Ubuntu 24.04.1 LTS\nnginx: 1.24.0\ndocker: 27.3.1\nlistening (all interfaces):\n  0.0.0.0:443\n  0.0.0.0:22\n" +
	"registry images (newest 1 per repository):\n  ghcr\tghcr.io/acme/web:2.0\tghcr.io/acme/web@sha256:abc\n" +
	"trivy db: 2026-12-09T18:12:00Z\n"

func fakeContainers() ([]exportContainer, error) {
	return []exportContainer{{Name: "web", Image: "ghcr.io/acme/web:2.0", ImageID: "sha256:111",
		RepoDigests: []string{"ghcr.io/acme/web@sha256:abc"}}}, nil
}

func TestExportIsOneJSONDocumentWithScanInventoryContainersAndIncidents(t *testing.T) {
	o := reportOps(t, map[string]string{
		"cve.jsonl":      fCrit + "\n" + fHigh + "\n" + fHost + "\n",
		"cve.prev.jsonl": fHost + "\n",
		"kev.txt":        "CVE-2026-0001\n",
		"coverage.txt":   "ok\thost\nERROR\tregistry:ecr\tdenied\n",
		"inventory.txt":  exportInventoryTxt,
	})
	if err := os.MkdirAll(filepath.Join(o.Reports, "logscan"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.Reports, "logscan", "incidents.json"), []byte(`{"window_hours":24,"incidents":[`+
		`{"kind":"web:sqli","severity":"high","where":"nginx","client":"c-0123456789","count":3,"detail":"union select"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := buildExport(o, time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC), fakeContainers)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got["schema_version"].(float64) != 1 || got["scan"] == "" {
		t.Fatalf("header %v %v", got["schema_version"], got["scan"])
	}
	if doc.Summary == nil || doc.Summary.Critical != 1 || doc.Summary.KEV != 1 || doc.Summary.NotScanned != 1 {
		t.Fatalf("summary %+v", doc.Summary)
	}
	var kev *exportFinding
	for i, f := range doc.Findings {
		if f.ID == "CVE-2026-0001" {
			kev = &doc.Findings[i]
		}
	}
	if kev == nil || !kev.KEV || kev.Kind != "ghcr" || kev.Target != "ghcr.io/acme/web:2.0" || kev.Fixed != "3.0.2" || !kev.New {
		t.Fatalf("KEV finding %+v", kev)
	}
	if len(doc.Upgrades) == 0 || doc.Upgrades[0].Pkg != "openssl" {
		t.Fatalf("upgrades %+v", doc.Upgrades)
	}
	inv := doc.Inventory
	if inv.Kernel != "6.8.0-49-generic" || inv.OS != "Ubuntu 24.04.1 LTS" || inv.Docker != "27.3.1" || len(inv.Listening) != 2 {
		t.Fatalf("inventory %+v", inv)
	}
	if len(inv.RegistryImages) != 1 || inv.RegistryImages[0].Ref != "ghcr.io/acme/web@sha256:abc" {
		t.Fatalf("registry images %+v", inv.RegistryImages)
	}
	if len(doc.Containers) != 1 || doc.Containers[0].RepoDigests[0] != "ghcr.io/acme/web@sha256:abc" {
		t.Fatalf("containers %+v", doc.Containers)
	}
	if len(doc.Incidents) != 1 || doc.IncidentsWindow != 24 || strings.Contains(string(b), "c-0123456789") {
		t.Fatalf("incidents %+v (client pseudonyms must not be exported)", doc.Incidents)
	}
	if len(doc.Coverage) != 2 || doc.Coverage[1].Status != "ERROR" {
		t.Fatalf("coverage %+v", doc.Coverage)
	}
}

func TestExportWithoutScanOrDockerStillAnswers(t *testing.T) {
	o := reportOps(t, map[string]string{"inventory.txt": exportInventoryTxt})
	doc := buildExport(o, time.Now(), func() ([]exportContainer, error) { return nil, errors.New("docker ps failed") })
	if doc.Summary != nil || doc.Scan != "" || len(doc.Findings) != 0 {
		t.Fatalf("no scan must leave the scan empty, got %+v", doc.Summary)
	}
	if doc.Inventory.Kernel == "" || doc.ContainersError != "docker ps failed" {
		t.Fatalf("inventory %+v error %q", doc.Inventory, doc.ContainersError)
	}
	listContainers = fakeContainers
	defer func() { listContainers = dockerContainers }()
	var b bytes.Buffer
	o.Out = &b
	if err := export(o, nil); err != nil || strings.Count(b.String(), "\n") != 1 {
		t.Fatalf("export must print one JSON line: %v %q", err, b.String())
	}
}

func TestExportCapKeepsTheMostUrgentFindingsOfEveryTarget(t *testing.T) {
	in := []exportFinding{
		{Target: "a", ID: "high-1", Severity: "HIGH"}, {Target: "a", ID: "high-2", Severity: "HIGH"},
		{Target: "a", ID: "accepted", Severity: "CRITICAL", Accepted: "until 2026-12-31"},
		{Target: "a", ID: "build", Severity: "CRITICAL", BuildOnly: true},
		{Target: "b", ID: "crit", Severity: "CRITICAL"}, {Target: "c", ID: "kev", Severity: "HIGH", KEV: true},
	}
	got, more := capFindings(in, 4)
	var ids []string
	for _, f := range got {
		ids = append(ids, f.ID)
	}
	if s := strings.Join(ids, " "); s != "kev crit high-1 high-2" || more != 2 {
		t.Fatalf("got %q, %d left out", s, more)
	}
	if all, more := capFindings(in, 100); len(all) != 6 || more != 0 {
		t.Fatalf("under the limit nothing is left out: %d, %d", len(all), more)
	}
}
