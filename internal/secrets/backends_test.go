package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MartoEporedia/agent-ops/internal/opsconf"
)

func conf(t *testing.T, s string) opsconf.Conf {
	p := filepath.Join(t.TempDir(), "secrets.conf")
	os.WriteFile(p, []byte(s), 0o600)
	return opsconf.Load(p)
}

func TestAzureNamesAreMapped(t *testing.T) {
	b, err := Make(conf(t, "OPS_SECRETS_BACKEND=azure\nAZURE_VAULT=v\nOPS_SECRETS_NAME={env}_env\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := b.SecretName("my_app"); got != "my-app-env" {
		t.Fatalf("got %q", got)
	}
}

func TestMissingSettingsAreReported(t *testing.T) {
	_, err := Make(conf(t, "OPS_SECRETS_BACKEND=gcp\n"))
	if err == nil || !strings.Contains(err.Error(), "GCP_PROJECT") {
		t.Fatalf("got %v", err)
	}
	if _, err := Make(conf(t, "OPS_SECRETS_BACKEND=s3\n")); err == nil {
		t.Fatal("unknown backend accepted")
	}
}

func TestSSMLimitFollowsTier(t *testing.T) {
	b, _ := Make(conf(t, "OPS_SECRETS_BACKEND=aws_ssm\nAWS_REGION=x\n"))
	if b.(awsSSM).max != 4096 || b.SecretName("app") != "/ops/app" {
		t.Fatal("standard tier")
	}
	b, _ = Make(conf(t, "OPS_SECRETS_BACKEND=aws_ssm\nAWS_REGION=x\nOPS_SSM_TIER=Advanced\n"))
	if b.(awsSSM).max != 8192 {
		t.Fatal("advanced tier")
	}
}
