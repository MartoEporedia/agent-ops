package modules

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	. "github.com/MartoEporedia/agent-ops/internal/ops"
	"github.com/MartoEporedia/agent-ops/internal/redact"
)

// Export: the last scan, the inventory, the running containers and the log incidents as one
// JSON document, for a control panel (Mission Control) that reads it through the
// ops-report-fetch forced command. Read-only; no container environment, no client addresses
// (incidents are already pseudonymized), no secrets.

const (
	exportSchema      = 1
	exportMaxFindings = 10000 // about 300 bytes each; the fetch gate cuts at 8 MB
	exportMaxIncident = 100
	exportMaxTitle    = 200
)

type exportFinding struct {
	Target    string `json:"target"`
	Kind      string `json:"kind"` // host, running, or the registry (ghcr, ecr, ocir)
	ID        string `json:"id"`
	Pkg       string `json:"pkg"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	KEV       bool   `json:"kev"`
	Accepted  string `json:"accepted,omitempty"`
	BuildOnly bool   `json:"build_only,omitempty"`
	New       bool   `json:"new,omitempty"`
}

type exportUpgrade struct {
	Pkg      string   `json:"pkg"`
	Fixed    string   `json:"fixed"`
	Action   string   `json:"action"`
	Findings int      `json:"findings"`
	Critical int      `json:"critical"`
	High     int      `json:"high"`
	KEV      int      `json:"kev"`
	Targets  []string `json:"targets"`
}

type exportCoverage struct {
	Status string `json:"status"` // ok, WARN, ERROR
	Target string `json:"target"`
	Detail string `json:"detail,omitempty"`
}

type exportRegistryImage struct {
	Registry string `json:"registry"`
	Image    string `json:"image"` // repository:tag
	Ref      string `json:"ref"`   // repository@sha256:...
}

type exportInventory struct {
	Kernel         string                `json:"kernel,omitempty"`
	OS             string                `json:"os,omitempty"`
	Nginx          string                `json:"nginx,omitempty"`
	Docker         string                `json:"docker,omitempty"`
	TrivyDB        string                `json:"trivy_db,omitempty"`
	Listening      []string              `json:"listening"`
	RegistryImages []exportRegistryImage `json:"registry_images"`
}

type exportContainer struct {
	Name        string   `json:"name"`
	Image       string   `json:"image"`    // as configured: repository:tag or repository@digest
	ImageID     string   `json:"image_id"` // sha256 of the local image
	RepoDigests []string `json:"repo_digests"`
	Created     string   `json:"image_created,omitempty"`
	Started     string   `json:"started,omitempty"`
}

type exportIncident struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Where    string `json:"where"`
	Count    int    `json:"count"`
	First    string `json:"first"`
	Last     string `json:"last"`
	Detail   string `json:"detail"`
}

type exportDoc struct {
	SchemaVersion   int               `json:"schema_version"`
	Host            string            `json:"host"`
	Generated       string            `json:"generated"`
	Scan            string            `json:"scan,omitempty"` // time of the last scan; empty when none ran yet
	KEVDate         string            `json:"kev_date,omitempty"`
	Summary         *hPoint           `json:"summary"`
	Findings        []exportFinding   `json:"findings"`
	MoreFindings    int               `json:"more_findings"`
	Upgrades        []exportUpgrade   `json:"upgrades"`
	Coverage        []exportCoverage  `json:"coverage"`
	Inventory       exportInventory   `json:"inventory"`
	Containers      []exportContainer `json:"containers"`
	ContainersError string            `json:"containers_error,omitempty"`
	Incidents       []exportIncident  `json:"incidents"`
	IncidentsWindow int               `json:"incidents_window_hours,omitempty"`
}

// listContainers is replaced in tests.
var listContainers = dockerContainers

func export(o *Ops, _ []string) error {
	doc := buildExport(o, time.Now(), listContainers)
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	fmt.Fprintln(o.Out, string(b))
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func buildExport(o *Ops, now time.Time, containers func() ([]exportContainer, error)) exportDoc {
	doc := exportDoc{SchemaVersion: exportSchema, Generated: now.UTC().Format(time.RFC3339),
		Findings: []exportFinding{}, Upgrades: []exportUpgrade{}, Coverage: []exportCoverage{},
		Containers: []exportContainer{}, Incidents: []exportIncident{},
		Inventory: exportInventory{Listening: []string{}, RegistryImages: []exportRegistryImage{}}}
	doc.Host, _ = os.Hostname()
	if d, ok := buildReport(o, now); ok {
		t := now
		if st, err := os.Stat(o.Reports + "/cve.jsonl"); err == nil {
			t = st.ModTime()
		}
		p := summaryOf(d, t)
		doc.Summary, doc.Scan, doc.KEVDate = &p, p.T.Format(time.RFC3339), d.KEVDate
		for _, tg := range d.Targets {
			for _, f := range tg.Findings {
				doc.Findings = append(doc.Findings, exportFinding{Target: tg.Name, Kind: tg.Kind, ID: f.ID, Pkg: f.Pkg,
					Installed: f.Installed, Fixed: f.Fixed, Severity: f.Severity, Title: clip(f.Title, exportMaxTitle),
					KEV: f.KEV, Accepted: f.Accepted, BuildOnly: f.BuildOnly, New: f.New})
			}
		}
		doc.Findings, doc.MoreFindings = capFindings(doc.Findings, exportMaxFindings)
		for _, u := range d.Upgrades {
			doc.Upgrades = append(doc.Upgrades, exportUpgrade{Pkg: u.Pkg, Fixed: u.Fixed, Action: u.Action,
				Findings: u.Findings, Critical: u.Critical, High: u.High, KEV: u.KEV, Targets: u.Targets})
		}
		for _, c := range d.Coverage {
			doc.Coverage = append(doc.Coverage, exportCoverage{Status: c.Status, Target: c.Target, Detail: redact.Lines(c.Detail)})
		}
		doc.Inventory = parseInventory(d.Inventory)
	} else if b, err := os.ReadFile(o.Reports + "/inventory.txt"); err == nil {
		doc.Inventory = parseInventory(string(b))
	}
	if list, err := containers(); err != nil {
		doc.ContainersError = clip(err.Error(), 200)
	} else {
		doc.Containers = list
	}
	doc.Incidents, doc.IncidentsWindow = readIncidents(o.Reports + "/logscan/incidents.json")
	return doc
}

// capFindings puts the most urgent findings of all targets first, then cuts: whatever the
// limit leaves out is the least urgent, never a whole target with its critical findings.
func capFindings(fs []exportFinding, limit int) ([]exportFinding, int) {
	rank := func(f exportFinding) int {
		r := 0
		if f.Accepted != "" || f.BuildOnly { // set aside: after everything that counts
			r += 4
		}
		if !f.KEV {
			r += 2
		}
		if f.Severity != "CRITICAL" {
			r++
		}
		return r
	}
	sort.SliceStable(fs, func(i, j int) bool { return rank(fs[i]) < rank(fs[j]) })
	if len(fs) <= limit {
		return fs, 0
	}
	return fs[:limit], len(fs) - limit
}

// parseInventory reads the inventory.txt that ops-scan writes (see bin/ops-scan, step 4).
func parseInventory(text string) exportInventory {
	inv := exportInventory{Listening: []string{}, RegistryImages: []exportRegistryImage{}}
	section := ""
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "  ") {
			v := strings.TrimSpace(l)
			switch section {
			case "listening":
				inv.Listening = append(inv.Listening, v)
			case "registry":
				if p := strings.Split(v, "\t"); len(p) == 3 {
					inv.RegistryImages = append(inv.RegistryImages, exportRegistryImage{Registry: p[0], Image: p[1], Ref: p[2]})
				}
			}
			continue
		}
		section = ""
		key, value, _ := strings.Cut(l, ": ")
		value = strings.TrimSpace(value)
		switch {
		case key == "kernel":
			inv.Kernel = value
		case key == "os":
			inv.OS = value
		case key == "nginx":
			inv.Nginx = value
		case key == "docker":
			inv.Docker = value
		case key == "trivy db":
			inv.TrivyDB = value
		case strings.HasPrefix(l, "listening"):
			section = "listening"
		case strings.HasPrefix(l, "registry images"):
			section = "registry"
		}
	}
	return inv
}

func readIncidents(path string) ([]exportIncident, int) {
	out := []exportIncident{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out, 0
	}
	var d struct {
		WindowHours int `json:"window_hours"`
		Incidents   []struct {
			Kind, Severity, Where, Detail, First, Last string
			Count                                      int
		} `json:"incidents"`
	}
	if json.Unmarshal(b, &d) != nil {
		return out, 0
	}
	for _, i := range d.Incidents {
		if len(out) == exportMaxIncident {
			break
		}
		// the client pseudonym is left out: a control panel has no use for it
		out = append(out, exportIncident{Kind: i.Kind, Severity: i.Severity, Where: i.Where, Count: i.Count,
			First: i.First, Last: i.Last, Detail: clip(redact.Lines(i.Detail), 200)})
	}
	return out, d.WindowHours
}

// dockerContainers lists the running containers with their image and its registry digests.
func dockerContainers() ([]exportContainer, error) {
	ids, err := Output(false, "docker", "ps", "-q", "--no-trunc")
	if err != nil {
		return nil, fmt.Errorf("docker ps failed")
	}
	list := strings.Fields(ids)
	if len(list) == 0 {
		return []exportContainer{}, nil
	}
	out, err := Output(false, "docker", append([]string{"inspect", "--format",
		"{{.Name}}\t{{.Config.Image}}\t{{.Image}}\t{{.State.StartedAt}}"}, list...)...)
	if err != nil {
		return nil, fmt.Errorf("docker inspect failed")
	}
	var cs []exportContainer
	images := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		p := strings.Split(l, "\t")
		if len(p) != 4 {
			continue
		}
		cs = append(cs, exportContainer{Name: strings.TrimPrefix(p[0], "/"), Image: p[1], ImageID: p[2], Started: p[3],
			RepoDigests: []string{}})
		images[p[2]] = true
	}
	var ids2 []string
	for id := range images {
		ids2 = append(ids2, id)
	}
	sort.Strings(ids2)
	digests := map[string][2]string{}
	if len(ids2) > 0 {
		if out, err := Output(false, "docker", append([]string{"image", "inspect", "--format",
			"{{.Id}}\t{{join .RepoDigests \" \"}}\t{{.Created}}"}, ids2...)...); err == nil {
			for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
				if p := strings.Split(l, "\t"); len(p) == 3 {
					digests[p[0]] = [2]string{p[1], p[2]}
				}
			}
		}
	}
	for i := range cs {
		if d, ok := digests[cs[i].ImageID]; ok {
			cs[i].RepoDigests = strings.Fields(d[0])
			cs[i].Created = d[1]
		}
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	return cs, nil
}
