package modules

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ1NqPBvhTMTIhbnvKoWCxeuRtdWZOsPLwWFdkgWfHNq"

var keyLines = []struct{ line, limits, key string }{
	{testKey + " me@host", "any command, no limits", testKey + " me@host"},
	{`command="/usr/local/bin/job",restrict ` + testKey + " a", "only /usr/local/bin/job, restrict", testKey + " a"},
	{`restrict,command="/bin/job --token=abc, \"x y\"",from="10.0.0.1,10.0.0.2" ` + testKey, "only /bin/job, restrict, from", testKey},
	{"restrict " + testKey, "any command, restrict", testKey},
	{`COMMAND="echo hi" ` + testKey, "only echo", testKey},
	{"# " + testKey, "", ""},
	{"", "", ""},
	{"garbage", "", ""},
}

func TestKeyLimits(t *testing.T) {
	for _, c := range keyLines {
		opts, key := splitKey(c.line)
		if key != c.key {
			t.Errorf("%q: key %q", c.line, key)
		}
		if key != "" && keyLimits(opts) != c.limits {
			t.Errorf("%q: limits %q, want %q", c.line, keyLimits(opts), c.limits)
		}
	}
}

// The shell version, installed where the binary is not, must say the same.
func TestKeyLimitsShell(t *testing.T) {
	src, err := os.ReadFile("../../lib/modules/system.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, body, found := strings.Cut(string(src), "\nops_key_limits() {")
	body, _, ended := strings.Cut(body, "\n}\n")
	if !found || !ended {
		t.Fatal("ops_key_limits not found")
	}
	in, want := "", ""
	for _, c := range keyLines {
		in += c.line + "\n"
		if c.key != "" {
			want += c.limits + "\t" + c.key + "\n"
		}
	}
	cmd := exec.Command("bash", "-c", "ops_key_limits() {"+body+"\n}\nops_key_limits")
	cmd.Stdin = strings.NewReader(in)
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != want {
		t.Fatalf("%v\n%s\nwant\n%s", err, out, want)
	}
}
