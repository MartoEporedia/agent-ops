package modules

import (
	"strings"
	"testing"
	"time"
)

func nf(where, id, pkg, src, fixed, sev, class, status string) string {
	return `{"where":"` + where + `","id":"` + id + `","pkg":"` + pkg + `","srcpkg":"` + src + `","installed":"1","fixed":"` + fixed +
		`","severity":"` + sev + `","title":"t","class":"` + class + `","type":"debian","status":"` + status + `"}`
}

const imgA, imgB = "image:reg/a:1", "image:reg/b:2"

func noiseOps(t *testing.T, extra ...string) reportData {
	t.Helper()
	lines := []string{
		// ffmpeg: one CVE in three binaries of one image → one finding
		nf(imgA, "CVE-2026-0010", "libavcodec59", "ffmpeg", "", "HIGH", "os-pkgs", "affected"),
		nf(imgA, "CVE-2026-0010", "libavformat59", "ffmpeg", "", "HIGH", "os-pkgs", "affected"),
		nf(imgA, "CVE-2026-0010", "libavutil57", "ffmpeg", "", "HIGH", "os-pkgs", "affected"),
		// the same CVE in another image is another finding
		nf(imgB, "CVE-2026-0010", "libavcodec59", "ffmpeg", "", "HIGH", "os-pkgs", "will_not_fix"),
		// build-only: kernel headers and a compiler; not counted
		nf(imgA, "CVE-2026-0020", "linux-libc-dev", "linux", "", "HIGH", "os-pkgs", "affected"),
		nf(imgA, "CVE-2026-0021", "gcc-14", "gcc-14", "14.3", "CRITICAL", "os-pkgs", "fixed"),
		// a build-only package that is known exploited still counts
		nf(imgA, "CVE-2026-0022", "libc6-dev", "glibc", "2.41-2", "HIGH", "os-pkgs", "fixed"),
		// one upgrade (openssl 3.5.1) closes three findings in two images
		nf(imgA, "CVE-2026-0030", "libssl3", "openssl", "3.5.1", "CRITICAL", "os-pkgs", "fixed"),
		nf(imgA, "CVE-2026-0031", "libssl3", "openssl", "3.5.1", "HIGH", "os-pkgs", "fixed"),
		nf(imgB, "CVE-2026-0030", "openssl", "openssl", "3.5.1", "CRITICAL", "os-pkgs", "fixed"),
		// a language package named like a -dev package is never build-only
		`{"where":"image:reg/b:2","id":"GHSA-xxxx","pkg":"left-pad-dev","installed":"1","fixed":"2","severity":"HIGH","class":"lang-pkgs","type":"npm"}`,
	}
	files := map[string]string{"cve.jsonl": strings.Join(lines, "\n") + "\n", "kev.txt": "CVE-2026-0022\n"}
	o := reportOps(t, files)
	for i := 0; i+1 < len(extra); i += 2 {
		o.Conf[extra[i]] = extra[i+1]
	}
	d, ok := buildReport(o, time.Now())
	if !ok {
		t.Fatal("no report")
	}
	return d
}

func TestNoiseGroupsBySourcePackageAndSkipsBuildOnly(t *testing.T) {
	d := noiseOps(t)
	// counted: ffmpeg×2 images, glibc (KEV), openssl×3, left-pad-dev = 7; build-only: 2
	if d.BuildOnly != 2 || d.Critical+d.High != 7 || d.Critical != 2 || d.KEV != 1 {
		t.Fatalf("build-only %d, critical %d, high %d, kev %d", d.BuildOnly, d.Critical, d.High, d.KEV)
	}
	var a rTarget
	for _, t := range d.Targets {
		if t.Name == "reg/a:1" {
			a = t
		}
	}
	var ff *rFinding
	for i, f := range a.Findings {
		if f.ID == "CVE-2026-0010" {
			if ff != nil {
				t.Fatal("ffmpeg's binaries must be one finding")
			}
			ff = &a.Findings[i]
		}
	}
	if ff == nil || ff.Pkg != "ffmpeg" || ff.BinList() != "libavcodec59, libavformat59, libavutil57" {
		t.Fatalf("grouped finding %+v", ff)
	}
	n := len(a.Findings)
	if !a.Findings[n-1].BuildOnly || !a.Findings[n-2].BuildOnly {
		t.Fatalf("build-only findings go last, even a critical one: %+v", a.Findings[n-2:])
	}
	if d.NoFix != 2 {
		t.Fatalf("without a fix: %d", d.NoFix)
	}
}

func TestNoiseUpgradesAndWaiting(t *testing.T) {
	d := noiseOps(t)
	if len(d.Upgrades) == 0 {
		t.Fatal("no upgrades")
	}
	u := d.Upgrades[0] // the KEV one first
	if u.Pkg != "glibc" || u.KEV != 1 {
		t.Fatalf("first upgrade %+v", u)
	}
	var ssl *rUpgrade
	for i := range d.Upgrades {
		if d.Upgrades[i].Pkg == "openssl" {
			ssl = &d.Upgrades[i]
		}
	}
	if ssl == nil || ssl.Findings != 3 || ssl.Critical != 2 || len(ssl.Targets) != 2 || !strings.HasPrefix(ssl.Action, "rebuild") {
		t.Fatalf("openssl upgrade %+v", ssl)
	}
	for _, u := range d.Upgrades {
		if u.Pkg == "left-pad-dev" && u.Action != "update the dependency" {
			t.Fatalf("language package action %q", u.Action)
		}
		if u.Pkg == "gcc-14" {
			t.Fatal("build-only packages are not upgrades to do")
		}
	}
	if len(d.Waiting) != 1 || d.Waiting[0].Pkg != "ffmpeg" || d.Waiting[0].Findings != 2 || d.Waiting[0].NotPlanned != 1 {
		t.Fatalf("waiting %+v", d.Waiting)
	}
}

func TestNoiseBuildOnlyCanBeTurnedOff(t *testing.T) {
	if d := noiseOps(t, "OPS_CVE_BUILD_ONLY", "none"); d.BuildOnly != 0 || d.Critical+d.High != 9 {
		t.Fatalf("none: build-only %d, counted %d", d.BuildOnly, d.Critical+d.High)
	}
	if d := noiseOps(t, "OPS_CVE_BUILD_ONLY", "^gcc-14$"); d.BuildOnly != 1 {
		t.Fatalf("custom pattern: build-only %d", d.BuildOnly)
	}
}

func TestNoiseRendersBinariesStatusAndSections(t *testing.T) {
	o := reportOps(t, map[string]string{"cve.jsonl": strings.Join([]string{
		nf(imgA, "CVE-2026-0010", "libavcodec59", "ffmpeg", "", "HIGH", "os-pkgs", "will_not_fix"),
		nf(imgA, "CVE-2026-0010", "libavutil57", "ffmpeg", "", "HIGH", "os-pkgs", "will_not_fix"),
		nf(imgA, "CVE-2026-0030", "libssl3", "openssl", "3.5.1", "CRITICAL", "os-pkgs", "fixed"),
		nf(imgA, "CVE-2026-0020", "linux-libc-dev", "linux", "", "HIGH", "os-pkgs", "affected"),
	}, "\n") + "\n"})
	out := render(t, o)
	for _, want := range []string{
		`<code>ffmpeg</code><br><span class="muted">libavcodec59, libavutil57</span>`,
		`<span class="badge acc">vendor: won&#39;t fix</span>`,
		`<span class="badge acc">build-only</span>`,
		`<a href="#upgrades">Upgrades</a>`, `<a href="#waiting">Waiting for a fix</a>`,
		`<dt>In build-only packages</dt><dd>1</dd>`,
		"rebuild on an updated base image",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}
