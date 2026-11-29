package opsconf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ops.conf")
	os.WriteFile(p, []byte(`# comment
OPS_A=plain
OPS_B="two words" # trailing
OPS_C='^(nginx|cron)(\.service)?$'
OPS_D="a"
OPS_D+=" b"
$(touch /tmp/pwned)
OPS_E=$(id)
not an assignment
OPS_G="^(nginx|cron)\.service$ \"q\" \\ \$x"
OPS_F="unterminated
`), 0o600)
	c := Load(p)
	want := map[string]string{"OPS_A": "plain", "OPS_B": "two words", "OPS_C": `^(nginx|cron)(\.service)?$`,
		"OPS_D": "a b", "OPS_E": "$(id)", "OPS_G": `^(nginx|cron)\.service$ "q" \ $x`}
	for k, v := range want {
		if c[k] != v {
			t.Errorf("%s = %q, want %q", k, c[k], v)
		}
	}
	if _, ok := c["OPS_F"]; ok {
		t.Error("unterminated quote must be ignored")
	}
	if _, err := os.Stat("/tmp/pwned"); err == nil {
		t.Error("the config file must never be executed")
	}
}
