"""Secret-store backends for ops-secrets.

One secret per env file; the secret value is the whole file. Every backend talks to
the provider's official CLI (no SDK dependencies) and follows the same split:

- reads use the machine's own identity (instance principal, instance profile,
  VM service account, managed identity), configured with no write permission;
- writes use a separate credential that only root can read (/etc/ops/...).

Values never appear in argv (the process list is visible to every user): they go
through 0600 temporary files or stdin, and are never printed.
"""
import base64
import json
import os
import re
import subprocess
import tempfile


class BackendError(Exception):
    pass


def run(cmd, env=None, input_=None):
    e = dict(os.environ)
    e.update(env or {})
    r = subprocess.run(cmd, input=input_, capture_output=True, env=e)
    if r.returncode != 0:
        msg = r.stderr.decode(errors="replace").strip()[-300:]
        raise BackendError(f"{cmd[0]} {' '.join(cmd[1:3])}: {msg}")
    return r.stdout


class TempSecretFile:
    """0600 file in a root-only directory, removed on exit."""

    def __init__(self, data: bytes, suffix=""):
        self.data, self.suffix = data, suffix

    def __enter__(self):
        fd, self.path = tempfile.mkstemp(prefix="ops-secrets-", suffix=self.suffix)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(self.data)
        return self.path

    def __exit__(self, *exc):
        try:
            os.unlink(self.path)
        except OSError:
            pass


class Backend:
    name = "base"
    max_bytes = None  # provider limit on one secret, checked before writing

    def __init__(self, conf):
        self.conf = conf
        self.template = conf.get("OPS_SECRETS_NAME", "{env}-env")

    def secret_name(self, env):
        return self.template.format(env=env)

    def read(self, env):  # -> bytes | None (None = the secret does not exist)
        raise NotImplementedError

    def write(self, env, data):  # -> version string
        raise NotImplementedError

    def describe(self):
        return self.name

    def check_size(self, data):
        if self.max_bytes and len(data) > self.max_bytes:
            raise BackendError(f"{self.name}: {len(data)} bytes, the limit is {self.max_bytes}")


class NoneBackend(Backend):
    name = "none"

    def read(self, env):
        raise BackendError("no secret store configured (OPS_SECRETS_BACKEND=none)")

    write = read


class OCI(Backend):
    """OCI Vault. Reader: instance principal (read secret-family). Writer: IAM user API
    key in OCI_WRITER_CONFIG (use secrets + use keys on the wrapping key)."""
    name = "oci"
    max_bytes = 25000

    def _oci(self, *args, write=False):
        auth = ["--config-file", self.conf["OCI_WRITER_CONFIG"]] if write else ["--auth", "instance_principal"]
        out = run(["oci", *auth, *args], env={"OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING": "True"})
        return json.loads(out) if out.strip() else None

    def _secret_id(self, env):
        data = self._oci("vault", "secret", "list", "--compartment-id", self.conf["OCI_COMPARTMENT"],
                         "--name", self.secret_name(env), "--all", "--lifecycle-state", "ACTIVE")
        data = (data or {}).get("data", [])
        if not data:
            return None
        if len(data) != 1:
            raise BackendError(f"{len(data)} active secrets named {self.secret_name(env)}")
        return data[0]["id"]

    def read(self, env):
        sid = self._secret_id(env)
        if sid is None:
            return None
        d = self._oci("secrets", "secret-bundle", "get", "--secret-id", sid, "--stage", "CURRENT")
        return base64.b64decode(d["data"]["secret-bundle-content"]["content"])

    def write(self, env, data):
        self.check_size(data)
        sid = self._secret_id(env)
        if sid is None:
            raise BackendError(f"secret {self.secret_name(env)} does not exist: create it with Terraform first")
        body = json.dumps({"secretId": sid, "secretContentContent": base64.b64encode(data).decode()})
        with TempSecretFile(body.encode(), ".json") as p:
            d = self._oci("vault", "secret", "update-base64", "--from-json", f"file://{p}",
                          "--wait-for-state", "ACTIVE", write=True)
        return str(d["data"].get("current-version-number"))


class AWSSecretsManager(Backend):
    """AWS Secrets Manager. Reader: instance profile with secretsmanager:GetSecretValue.
    Writer: profile AWS_WRITER_PROFILE from AWS_WRITER_CONFIG / AWS_WRITER_CREDENTIALS
    (secretsmanager:PutSecretValue on the env secrets only)."""
    name = "aws_sm"
    max_bytes = 65536

    def _env(self, write):
        if write:
            return {"AWS_CONFIG_FILE": self.conf.get("AWS_WRITER_CONFIG", "/etc/ops/aws/config"),
                    "AWS_SHARED_CREDENTIALS_FILE": self.conf.get("AWS_WRITER_CREDENTIALS", "/etc/ops/aws/credentials"),
                    "AWS_PROFILE": self.conf.get("AWS_WRITER_PROFILE", "ops-writer")}
        if self.conf.get("AWS_READER_PROFILE"):
            # hosts outside EC2: an explicit read-only profile (e.g. an IAM Roles Anywhere profile)
            return {"AWS_CONFIG_FILE": self.conf.get("AWS_READER_CONFIG", "/etc/ops/aws/reader-config"),
                    "AWS_SHARED_CREDENTIALS_FILE": self.conf.get("AWS_READER_CREDENTIALS", "/etc/ops/aws/reader-credentials"),
                    "AWS_PROFILE": self.conf["AWS_READER_PROFILE"]}
        # reader on EC2: only the instance profile, never credentials lying around in /root/.aws
        return {"AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_PROFILE": ""}

    def _aws(self, *args, write=False):
        out = run(["aws", "--region", self.conf["AWS_REGION"], "--output", "json", *args], env=self._env(write))
        return json.loads(out) if out.strip() else {}

    def read(self, env):
        try:
            d = self._aws("secretsmanager", "get-secret-value", "--secret-id", self.secret_name(env))
        except BackendError as e:
            if "ResourceNotFoundException" in str(e):
                return None
            raise
        if "SecretString" in d:
            return d["SecretString"].encode()
        return base64.b64decode(d["SecretBinary"])

    def write(self, env, data):
        self.check_size(data)
        with TempSecretFile(data) as p:
            d = self._aws("secretsmanager", "put-secret-value", "--secret-id", self.secret_name(env),
                          "--secret-string", f"file://{p}", write=True)
        return d.get("VersionId", "?")


class AWSParameterStore(AWSSecretsManager):
    """AWS SSM Parameter Store, SecureString. Reader: ssm:GetParameter + kms:Decrypt.
    Writer: ssm:PutParameter. 4 KB per parameter (standard) or 8 KB (OPS_SSM_TIER=Advanced)."""
    name = "aws_ssm"

    def __init__(self, conf):
        super().__init__(conf)
        self.template = conf.get("OPS_SECRETS_NAME", "/ops/{env}")
        self.tier = conf.get("OPS_SSM_TIER", "Standard")
        self.max_bytes = 8192 if self.tier == "Advanced" else 4096

    def read(self, env):
        try:
            d = self._aws("ssm", "get-parameter", "--name", self.secret_name(env), "--with-decryption")
        except BackendError as e:
            if "ParameterNotFound" in str(e):
                return None
            raise
        return d["Parameter"]["Value"].encode()

    def write(self, env, data):
        self.check_size(data)
        with TempSecretFile(data) as p:
            d = self._aws("ssm", "put-parameter", "--name", self.secret_name(env), "--type", "SecureString",
                          "--tier", self.tier, "--overwrite", "--value", f"file://{p}", write=True)
        return str(d.get("Version", "?"))


class GCP(Backend):
    """Google Secret Manager. Reader: the VM service account with
    roles/secretmanager.secretAccessor (gcloud config in GCP_READER_CONFIG, no login:
    metadata credentials). Writer: impersonation of GCP_WRITER_SA
    (roles/secretmanager.secretVersionAdder), from the reader identity."""
    name = "gcp"
    max_bytes = 65536

    def _gcloud(self, *args, write=False):
        cmd = ["gcloud", *args, "--project", self.conf["GCP_PROJECT"], "--quiet"]
        if write:
            cmd.append(f"--impersonate-service-account={self.conf['GCP_WRITER_SA']}")
        return run(cmd, env={"CLOUDSDK_CONFIG": self.conf.get("GCP_READER_CONFIG", "/var/lib/ops/gcloud")})

    def read(self, env):
        with TempSecretFile(b"") as p:
            try:
                self._gcloud("secrets", "versions", "access", "latest", "--secret", self.secret_name(env),
                             f"--out-file={p}")
            except BackendError as e:
                if "NOT_FOUND" in str(e):
                    return None
                raise
            with open(p, "rb") as f:
                return f.read()

    def write(self, env, data):
        self.check_size(data)
        with TempSecretFile(data) as p:
            out = self._gcloud("secrets", "versions", "add", self.secret_name(env), f"--data-file={p}",
                               "--format=value(name)", write=True)
        return out.decode().strip().rsplit("/", 1)[-1] or "?"


class Azure(Backend):
    """Azure Key Vault secrets. Reader: the VM managed identity with "Key Vault Secrets
    User" (az login --identity, config in AZURE_READER_CONFIG). Writer: a service
    principal with "Key Vault Secrets Officer", logged in once by the installer into
    AZURE_WRITER_CONFIG (root-only). Names allow only [0-9a-zA-Z-]."""
    name = "azure"
    max_bytes = 25000

    def secret_name(self, env):
        return re.sub(r"[^0-9a-zA-Z-]", "-", super().secret_name(env))

    def _az(self, *args, write=False):
        cfg = self.conf.get("AZURE_WRITER_CONFIG", "/etc/ops/azure") if write \
            else self.conf.get("AZURE_READER_CONFIG", "/var/lib/ops/azure")
        if not write and not os.path.exists(os.path.join(cfg, "azureProfile.json")):
            run(["az", "login", "--identity", "--output", "none"], env={"AZURE_CONFIG_DIR": cfg})
        out = run(["az", *args, "--vault-name", self.conf["AZURE_VAULT"], "--output", "json"],
                  env={"AZURE_CONFIG_DIR": cfg})
        return json.loads(out) if out.strip() else {}

    def read(self, env):
        try:
            d = self._az("keyvault", "secret", "show", "--name", self.secret_name(env))
        except BackendError as e:
            if "SecretNotFound" in str(e) or "NotFound" in str(e):
                return None
            raise
        return d["value"].encode()

    def write(self, env, data):
        self.check_size(data)
        with TempSecretFile(data) as p:
            d = self._az("keyvault", "secret", "set", "--name", self.secret_name(env), "--file", p,
                         "--encoding", "utf-8", write=True)
        return d.get("id", "?").rsplit("/", 1)[-1]


BACKENDS = {b.name: b for b in (NoneBackend, OCI, AWSSecretsManager, AWSParameterStore, GCP, Azure)}
REQUIRED = {
    "oci": ["OCI_COMPARTMENT", "OCI_WRITER_CONFIG"],
    "aws_sm": ["AWS_REGION"],
    "aws_ssm": ["AWS_REGION"],
    "gcp": ["GCP_PROJECT", "GCP_WRITER_SA"],
    "azure": ["AZURE_VAULT"],
    "none": [],
}


def make(conf):
    name = conf.get("OPS_SECRETS_BACKEND", "none")
    if name not in BACKENDS:
        raise BackendError(f"unknown backend {name!r} (one of: {', '.join(BACKENDS)})")
    missing = [k for k in REQUIRED[name] if not conf.get(k)]
    if missing:
        raise BackendError(f"backend {name}: missing {', '.join(missing)} in secrets.conf")
    return BACKENDS[name](conf)
