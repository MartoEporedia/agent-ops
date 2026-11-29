//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MartoEporedia/agent-ops/internal/opsconf"
)

func conf(t *testing.T, text string) opsconf.Conf {
	p := filepath.Join(t.TempDir(), "ops.conf")
	os.WriteFile(p, []byte(text), 0o600)
	return opsconf.Load(p)
}

func TestDailyReport(t *testing.T) {
	d := t.TempDir()
	w := newWatch(conf(t, "OPS_DAILY_DIR="+d+"\nOPS_DAILY_LATE_UTC=00:00\n"))
	if w.daily() != nil {
		t.Fatal("never ran yet: must stay silent")
	}
	os.WriteFile(d+"/2000-01-01.summary.txt", []byte("OK"), 0o600)
	if len(w.daily()) != 1 {
		t.Fatal("missing today's report must be reported")
	}
	os.WriteFile(d+"/"+time.Now().UTC().Format("2006-01-02")+".summary.txt", []byte("OK"), 0o600)
	if w.daily() != nil {
		t.Fatal("present today: silent")
	}
	if newWatch(conf(t, "")).daily() != nil {
		t.Fatal("off by default")
	}
}

func TestWebSkipsSymlinksAndHonoursOffset(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().In(time.FixedZone("CET", 3600)).Format("02/Jan/2006:15:04:05 -0700")
	line := `1.2.3.4 - - [` + now + `] "GET / HTTP/1.1" 500 0`
	body := strings.Repeat(line+"\n", 30)
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte(body), 0o600)
	logs := filepath.Join(dir, "logs")
	os.Mkdir(logs, 0o700)
	os.Symlink(secret, filepath.Join(logs, "access.log"))
	w := newWatch(conf(t, `OPS_NGINX_ACCESS_GLOBS="`+logs+`/access.log"`+"\nOPS_WATCH_5XX=10\n"))
	if len(w.web()) != 0 {
		t.Fatal("a symlinked log must not be read")
	}
	os.Remove(filepath.Join(logs, "access.log"))
	os.WriteFile(filepath.Join(logs, "access.log"), []byte(body), 0o600)
	if _, ok := w.web()["5xx:logs"]; !ok {
		t.Fatalf("5xx spike not found: %v", w.web())
	}
}

func TestIntegrityDiffAndRecursiveGlob(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(d+"/lib/sub", 0o700)
	os.WriteFile(d+"/lib/sub/a", []byte("1"), 0o600)
	w := newWatch(conf(t, ""))
	w.integrityGlobs = []string{d + "/lib/**"}
	base := w.hashes()
	if len(base) != 1 {
		t.Fatalf("recursive glob: %v", base)
	}
	os.WriteFile(d+"/lib/sub/a", []byte("2"), 0o600)
	os.WriteFile(d+"/lib/b", []byte("x"), 0o600)
	os.Symlink("/bin/sh", d+"/lib/.hidden-link")
	a, r, c := diff(base, w.hashes())
	if len(a) != 2 || len(r) != 0 || len(c) != 1 {
		t.Fatalf("diff: +%v -%v ~%v", a, r, c)
	}
}

func TestStateFormatMatchesPython(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(d+"/state.json", []byte(`{"active": {"mem": "x"}, "integrity": {"/a": "h"}, "last_run": 1795955800.5, "ports": ["tcp 0.0.0.0:22 sshd"]}`), 0o600)
	w := newWatch(conf(t, "OPS_WATCH_STATE="+d+"\n"))
	st := w.load()
	if st.Active["mem"] != "x" || st.Integrity["/a"] != "h" || st.LastRun == 0 || len(st.Ports) != 1 {
		t.Fatalf("state not read: %+v", st)
	}
}
