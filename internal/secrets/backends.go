// Package secrets implements the secret-store backends of ops-secrets.
//
// One secret per env file; the value is the whole file. Every backend talks to the
// provider's official CLI and keeps the same split as the Python version:
//   - reads use the machine's own identity (instance principal, instance profile, VM
//     service account, managed identity);
//   - writes use a separate credential that only root can read.
//
// Values never appear in argv: they go through 0600 temporary files and are never printed.
package secrets

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/MartoEporedia/agent-ops/internal/opsconf"
)

type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func errf(format string, a ...any) error { return &Error{fmt.Sprintf(format, a...)} }

// Backend reads and writes one env file per secret. Read returns (nil, nil) when the
// secret does not exist.
type Backend interface {
	Name() string
	SecretName(env string) string
	Read(env string) ([]byte, error)
	Write(env string, data []byte) (string, error)
}

func run(env map[string]string, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		a := args
		if len(a) > 2 {
			a = a[:2]
		}
		return nil, errf("%s %s: %s", name, strings.Join(a, " "), msg)
	}
	return out, nil
}

// tempSecret writes data to a 0600 temp file and returns its path and a cleanup.
func tempSecret(data []byte) (string, func(), error) {
	f, err := os.CreateTemp("", "ops-secrets-")
	if err != nil {
		return "", nil, err
	}
	f.Chmod(0o600)
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", nil, err
	}
	f.Close()
	return f.Name(), func() { os.Remove(f.Name()) }, nil
}

type base struct {
	conf     opsconf.Conf
	template string
	max      int
}

func (b base) SecretName(env string) string { return strings.ReplaceAll(b.template, "{env}", env) }

func (b base) checkSize(name string, data []byte) error {
	if b.max > 0 && len(data) > b.max {
		return errf("%s: %d bytes, the limit is %d", name, len(data), b.max)
	}
	return nil
}

func jsonOut(b []byte) map[string]any {
	m := map[string]any{}
	if len(strings.TrimSpace(string(b))) > 0 {
		json.Unmarshal(b, &m)
	}
	return m
}

// ---------- none ----------

type none struct{ base }

func (none) Name() string { return "none" }
func (none) Read(string) ([]byte, error) {
	return nil, errf("no secret store configured (OPS_SECRETS_BACKEND=none)")
}
func (none) Write(string, []byte) (string, error) {
	return "", errf("no secret store configured (OPS_SECRETS_BACKEND=none)")
}

// ---------- OCI Vault ----------

type oci struct{ base }

func (oci) Name() string { return "oci" }

func (o oci) cli(write bool, args ...string) (map[string]any, error) {
	auth := []string{"--auth", "instance_principal"}
	if write {
		auth = []string{"--config-file", o.conf.Get("OCI_WRITER_CONFIG", "")}
	}
	b, err := run(map[string]string{"OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING": "True"}, "oci", append(auth, args...)...)
	if err != nil {
		return nil, err
	}
	return jsonOut(b), nil
}

func (o oci) secretID(env string) (string, error) {
	d, err := o.cli(false, "vault", "secret", "list", "--compartment-id", o.conf.Get("OCI_COMPARTMENT", ""),
		"--name", o.SecretName(env), "--all", "--lifecycle-state", "ACTIVE")
	if err != nil {
		return "", err
	}
	list, _ := d["data"].([]any)
	if len(list) == 0 {
		return "", nil
	}
	if len(list) != 1 {
		return "", errf("%d active secrets named %s", len(list), o.SecretName(env))
	}
	m, _ := list[0].(map[string]any)
	id, _ := m["id"].(string)
	return id, nil
}

func (o oci) Read(env string) ([]byte, error) {
	id, err := o.secretID(env)
	if err != nil || id == "" {
		return nil, err
	}
	d, err := o.cli(false, "secrets", "secret-bundle", "get", "--secret-id", id, "--stage", "CURRENT")
	if err != nil {
		return nil, err
	}
	data, _ := d["data"].(map[string]any)
	content, _ := data["secret-bundle-content"].(map[string]any)
	s, _ := content["content"].(string)
	return base64.StdEncoding.DecodeString(s)
}

func (o oci) Write(env string, data []byte) (string, error) {
	if err := o.checkSize("oci", data); err != nil {
		return "", err
	}
	id, err := o.secretID(env)
	if err != nil {
		return "", err
	}
	if id == "" {
		return "", errf("secret %s does not exist: create it with Terraform first", o.SecretName(env))
	}
	body, _ := json.Marshal(map[string]string{"secretId": id, "secretContentContent": base64.StdEncoding.EncodeToString(data)})
	p, done, err := tempSecret(body)
	if err != nil {
		return "", err
	}
	defer done()
	d, err := o.cli(true, "vault", "secret", "update-base64", "--from-json", "file://"+p, "--wait-for-state", "ACTIVE")
	if err != nil {
		return "", err
	}
	dd, _ := d["data"].(map[string]any)
	return fmt.Sprint(dd["current-version-number"]), nil
}

// ---------- AWS ----------

type awsSM struct{ base }

func (awsSM) Name() string { return "aws_sm" }

func (a awsSM) env(write bool) map[string]string {
	if write {
		return map[string]string{
			"AWS_CONFIG_FILE":             a.conf.Get("AWS_WRITER_CONFIG", "/etc/ops/aws/config"),
			"AWS_SHARED_CREDENTIALS_FILE": a.conf.Get("AWS_WRITER_CREDENTIALS", "/etc/ops/aws/credentials"),
			"AWS_PROFILE":                 a.conf.Get("AWS_WRITER_PROFILE", "ops-writer"),
		}
	}
	if p := a.conf.Get("AWS_READER_PROFILE", ""); p != "" { // hosts outside EC2
		return map[string]string{
			"AWS_CONFIG_FILE":             a.conf.Get("AWS_READER_CONFIG", "/etc/ops/aws/reader-config"),
			"AWS_SHARED_CREDENTIALS_FILE": a.conf.Get("AWS_READER_CREDENTIALS", "/etc/ops/aws/reader-credentials"),
			"AWS_PROFILE":                 p,
		}
	}
	// on EC2: only the instance profile, never credentials lying around in /root/.aws
	return map[string]string{"AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_PROFILE": ""}
}

func (a awsSM) cli(write bool, args ...string) (map[string]any, error) {
	b, err := run(a.env(write), "aws", append([]string{"--region", a.conf.Get("AWS_REGION", ""), "--output", "json"}, args...)...)
	if err != nil {
		return nil, err
	}
	return jsonOut(b), nil
}

func (a awsSM) Read(env string) ([]byte, error) {
	d, err := a.cli(false, "secretsmanager", "get-secret-value", "--secret-id", a.SecretName(env))
	if err != nil {
		if strings.Contains(err.Error(), "ResourceNotFoundException") {
			return nil, nil
		}
		return nil, err
	}
	if s, ok := d["SecretString"].(string); ok {
		return []byte(s), nil
	}
	s, _ := d["SecretBinary"].(string)
	return base64.StdEncoding.DecodeString(s)
}

func (a awsSM) Write(env string, data []byte) (string, error) {
	if err := a.checkSize("aws_sm", data); err != nil {
		return "", err
	}
	p, done, err := tempSecret(data)
	if err != nil {
		return "", err
	}
	defer done()
	d, err := a.cli(true, "secretsmanager", "put-secret-value", "--secret-id", a.SecretName(env), "--secret-string", "file://"+p)
	if err != nil {
		return "", err
	}
	if v, ok := d["VersionId"].(string); ok {
		return v, nil
	}
	return "?", nil
}

type awsSSM struct {
	awsSM
	tier string
}

func (awsSSM) Name() string { return "aws_ssm" }

func (a awsSSM) Read(env string) ([]byte, error) {
	d, err := a.cli(false, "ssm", "get-parameter", "--name", a.SecretName(env), "--with-decryption")
	if err != nil {
		if strings.Contains(err.Error(), "ParameterNotFound") {
			return nil, nil
		}
		return nil, err
	}
	p, _ := d["Parameter"].(map[string]any)
	v, _ := p["Value"].(string)
	return []byte(v), nil
}

func (a awsSSM) Write(env string, data []byte) (string, error) {
	if err := a.checkSize("aws_ssm", data); err != nil {
		return "", err
	}
	p, done, err := tempSecret(data)
	if err != nil {
		return "", err
	}
	defer done()
	d, err := a.cli(true, "ssm", "put-parameter", "--name", a.SecretName(env), "--type", "SecureString",
		"--tier", a.tier, "--overwrite", "--value", "file://"+p)
	if err != nil {
		return "", err
	}
	return fmt.Sprint(d["Version"]), nil
}

// ---------- Google Secret Manager ----------

type gcp struct{ base }

func (gcp) Name() string { return "gcp" }

func (g gcp) cli(write bool, args ...string) ([]byte, error) {
	args = append(args, "--project", g.conf.Get("GCP_PROJECT", ""), "--quiet")
	if write {
		args = append(args, "--impersonate-service-account="+g.conf.Get("GCP_WRITER_SA", ""))
	}
	return run(map[string]string{"CLOUDSDK_CONFIG": g.conf.Get("GCP_READER_CONFIG", "/var/lib/ops/gcloud")}, "gcloud", args...)
}

func (g gcp) Read(env string) ([]byte, error) {
	p, done, err := tempSecret(nil)
	if err != nil {
		return nil, err
	}
	defer done()
	if _, err := g.cli(false, "secrets", "versions", "access", "latest", "--secret", g.SecretName(env), "--out-file="+p); err != nil {
		if strings.Contains(err.Error(), "NOT_FOUND") {
			return nil, nil
		}
		return nil, err
	}
	return os.ReadFile(p)
}

func (g gcp) Write(env string, data []byte) (string, error) {
	if err := g.checkSize("gcp", data); err != nil {
		return "", err
	}
	p, done, err := tempSecret(data)
	if err != nil {
		return "", err
	}
	defer done()
	out, err := g.cli(true, "secrets", "versions", "add", g.SecretName(env), "--data-file="+p, "--format=value(name)")
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(out))
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	if s == "" {
		s = "?"
	}
	return s, nil
}

// ---------- Azure Key Vault ----------

type azure struct{ base }

func (azure) Name() string { return "azure" }

var azName = regexp.MustCompile(`[^0-9a-zA-Z-]`)

func (a azure) SecretName(env string) string {
	return azName.ReplaceAllString(a.base.SecretName(env), "-")
}

func (a azure) cli(write bool, args ...string) (map[string]any, error) {
	cfg := a.conf.Get("AZURE_READER_CONFIG", "/var/lib/ops/azure")
	if write {
		cfg = a.conf.Get("AZURE_WRITER_CONFIG", "/etc/ops/azure")
	}
	if !write {
		if _, err := os.Stat(cfg + "/azureProfile.json"); err != nil {
			if _, err := run(map[string]string{"AZURE_CONFIG_DIR": cfg}, "az", "login", "--identity", "--output", "none"); err != nil {
				return nil, err
			}
		}
	}
	b, err := run(map[string]string{"AZURE_CONFIG_DIR": cfg}, "az", append(args, "--vault-name", a.conf.Get("AZURE_VAULT", ""), "--output", "json")...)
	if err != nil {
		return nil, err
	}
	return jsonOut(b), nil
}

func (a azure) Read(env string) ([]byte, error) {
	d, err := a.cli(false, "keyvault", "secret", "show", "--name", a.SecretName(env))
	if err != nil {
		if strings.Contains(err.Error(), "NotFound") {
			return nil, nil
		}
		return nil, err
	}
	v, _ := d["value"].(string)
	return []byte(v), nil
}

func (a azure) Write(env string, data []byte) (string, error) {
	if err := a.checkSize("azure", data); err != nil {
		return "", err
	}
	p, done, err := tempSecret(data)
	if err != nil {
		return "", err
	}
	defer done()
	d, err := a.cli(true, "keyvault", "secret", "set", "--name", a.SecretName(env), "--file", p, "--encoding", "utf-8")
	if err != nil {
		return "", err
	}
	id, _ := d["id"].(string)
	if i := strings.LastIndex(id, "/"); i >= 0 {
		return id[i+1:], nil
	}
	return "?", nil
}

// ---------- factory ----------

var required = map[string][]string{
	"oci": {"OCI_COMPARTMENT", "OCI_WRITER_CONFIG"}, "aws_sm": {"AWS_REGION"}, "aws_ssm": {"AWS_REGION"},
	"gcp": {"GCP_PROJECT", "GCP_WRITER_SA"}, "azure": {"AZURE_VAULT"}, "none": {},
}

// Make returns the backend configured in secrets.conf.
func Make(c opsconf.Conf) (Backend, error) {
	name := c.Get("OPS_SECRETS_BACKEND", "none")
	req, ok := required[name]
	if !ok {
		return nil, errf("unknown backend %q (one of: oci, aws_sm, aws_ssm, gcp, azure, none)", name)
	}
	var missing []string
	for _, k := range req {
		if c.Get(k, "") == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return nil, errf("backend %s: missing %s in secrets.conf", name, strings.Join(missing, ", "))
	}
	b := base{conf: c, template: c.Get("OPS_SECRETS_NAME", "{env}-env")}
	switch name {
	case "oci":
		b.max = 25000
		return oci{b}, nil
	case "aws_sm":
		b.max = 65536
		return awsSM{b}, nil
	case "aws_ssm":
		b.template = c.Get("OPS_SECRETS_NAME", "/ops/{env}")
		tier := c.Get("OPS_SSM_TIER", "Standard")
		b.max = 4096
		if tier == "Advanced" {
			b.max = 8192
		}
		return awsSSM{awsSM{b}, tier}, nil
	case "gcp":
		b.max = 65536
		return gcp{b}, nil
	case "azure":
		b.max = 25000
		return azure{b}, nil
	}
	return none{b}, nil
}
