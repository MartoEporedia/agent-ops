"""ops-secrets against fake provider CLIs: every backend, same behaviour."""
import json
import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FAKE = REPO / "tests" / "fakecli"
SECRET_VALUE = "s3cr3t-VALUE-never-in-argv"

BACKENDS = {
    "oci": ("OCI_COMPARTMENT=ocid1.compartment\nOCI_WRITER_CONFIG=/etc/ops/oci/config\n", "app-env"),
    "aws_sm": ("AWS_REGION=eu-south-1\n", "app-env"),
    "aws_ssm": ("AWS_REGION=eu-south-1\n", "/ops/app"),
    "gcp": ("GCP_PROJECT=p\nGCP_WRITER_SA=writer@p.iam.gserviceaccount.com\n", "app-env"),
    "azure": ("AZURE_VAULT=v\nAZURE_WRITER_CONFIG={tmp}/az-writer\nAZURE_READER_CONFIG={tmp}/az-reader\n", "app-env"),
}


@pytest.fixture(params=sorted(BACKENDS))
def env(request, tmp_path):
    name = request.param
    extra, secret = BACKENDS[name]
    etc = tmp_path / "etc"; etc.mkdir()
    (etc / "secrets.conf").write_text(f"OPS_SECRETS_BACKEND={name}\n" + extra.format(tmp=tmp_path))
    envfile = tmp_path / "app.env"
    (etc / "envs.conf").write_text(f"app {envfile} root:root 0640 myapp\n")
    store = tmp_path / "store"; store.mkdir()
    (store / secret.replace("/", "%2F")).write_text("A=1\nB=two\n")
    e = dict(os.environ, OPS_ETC=str(etc), FAKE_STORE=str(store), FAKE_LOG=str(tmp_path / "log"),
             OPS_SECRETS_LOCK=str(tmp_path / "lock"), PATH=f"{FAKE}:{os.environ['PATH']}")
    e.pop("SUDO_USER", None)
    return {"env": e, "file": envfile, "log": tmp_path / "log", "store": store, "secret": secret, "name": name}


# SECRETS_BIN: run the suite against another implementation (the Go binary)
BIN = os.environ.get("SECRETS_BIN") or str(REPO / "bin" / "ops-secrets")
python_only = pytest.mark.skipif(bool(os.environ.get("SECRETS_BIN")), reason="tests the Python module directly")


def ops(ctx, *args, stdin=None):
    return subprocess.run([BIN, *args], input=stdin, capture_output=True,
                          text=True, env=ctx["env"])


def calls(ctx):
    return [json.loads(l) for l in ctx["log"].read_text().splitlines()] if ctx["log"].exists() else []


def test_check_reports_missing_then_ok_after_boot_sync(env):
    assert "MISSING" in ops(env, "check").stdout
    r = ops(env, "sync", "--boot")
    assert r.returncode == 0, r.stderr
    assert env["file"].read_text() == "A=1\nB=two\n"
    assert oct(env["file"].stat().st_mode)[-3:] == "640"
    assert ops(env, "check").stdout.startswith("OK")


def test_keys_never_prints_values(env):
    ops(env, "sync", "--boot")
    r = ops(env, "keys", "app")
    assert r.stdout.split() == ["A", "B"]
    assert "two" not in r.stdout


def test_set_writes_store_with_writer_and_regenerates_file(env):
    ops(env, "sync", "--boot")
    r = ops(env, "set", "--", "app", "NEW", stdin=SECRET_VALUE + "\n")
    assert r.returncode == 0, r.stderr
    assert f"NEW={SECRET_VALUE}" in env["file"].read_text()
    assert "stack-up myapp" in r.stdout
    log = calls(env)
    writes = [c for c in log if any(w in " ".join(c["argv"]) for w in ("update-base64", "put-", "versions add", "secret set"))]
    assert writes and all(c["id"] == "writer" for c in writes)
    assert all(c["id"] == "reader" for c in log if c not in writes)
    assert SECRET_VALUE not in env["log"].read_text(), "a value reached argv"
    assert SECRET_VALUE not in r.stdout + r.stderr


def test_set_refused_when_disk_was_edited_locally(env):
    ops(env, "sync", "--boot")
    env["file"].write_text("A=1\nB=edited-by-hand\n")
    r = ops(env, "set", "--", "app", "X", stdin="1")
    assert r.returncode != 0 and "NOT aligned" in r.stderr
    assert "edited-by-hand" in env["file"].read_text()


def test_unset_and_duplicate_key_guard(env):
    ops(env, "sync", "--boot")
    assert ops(env, "unset", "--", "app", "A").returncode == 0
    assert env["file"].read_text() == "B=two\n"
    assert ops(env, "unset", "--", "app", "A").returncode != 0


def test_unknown_env_and_bad_key_are_refused(env):
    assert ops(env, "keys", "nope").returncode == 2
    ops(env, "sync", "--boot")
    assert ops(env, "set", "--", "app", "BAD-KEY", stdin="1").returncode == 2
    assert ops(env, "set", "--", "app", "K", stdin="multi\nline").returncode == 2


def test_value_with_newline_refused_and_size_limit(env):
    ops(env, "sync", "--boot")
    big = "x" * 70000
    r = ops(env, "set", "--", "app", "BIG", stdin=big)
    assert r.returncode != 0 and "limit" in r.stderr


def test_refuses_to_write_through_a_symlink(env, tmp_path):
    target = tmp_path / "victim"; target.write_text("keep")
    env["file"].symlink_to(target)
    r = ops(env, "sync", "--boot")
    assert r.returncode != 0 and "symlink" in r.stderr
    assert target.read_text() == "keep"


@python_only
def test_azure_names_are_mapped(tmp_path):
    import sys
    sys.path.insert(0, str(REPO / "lib" / "secrets"))
    import backends
    b = backends.make({"OPS_SECRETS_BACKEND": "azure", "AZURE_VAULT": "v", "OPS_SECRETS_NAME": "{env}_env"})
    assert b.secret_name("my_app") == "my-app-env"


@python_only
def test_missing_settings_are_reported(tmp_path):
    import sys
    sys.path.insert(0, str(REPO / "lib" / "secrets"))
    import backends
    with pytest.raises(backends.BackendError, match="GCP_PROJECT"):
        backends.make({"OPS_SECRETS_BACKEND": "gcp"})


def test_refuses_a_directory_writable_by_others(env):
    env["file"].parent.chmod(0o777)
    try:
        r = ops(env, "sync", "--boot")
        assert r.returncode != 0 and "not writable by others" in r.stderr
    finally:
        env["file"].parent.chmod(0o755)


def test_group_writable_and_other_owners_only_when_configured(env):
    d = env["file"].parent
    d.chmod(0o775)
    try:
        assert ops(env, "sync", "--boot").returncode != 0
        conf = Path(env["env"]["OPS_ETC"]) / "secrets.conf"
        conf.write_text(conf.read_text() + "OPS_SECRETS_GROUP_WRITABLE_DIRS=yes\n")
        assert ops(env, "sync", "--boot").returncode == 0
        os.chown(d, 65534, 65534)
        assert ops(env, "sync", "--boot").returncode != 0
        conf.write_text(conf.read_text() + 'OPS_SECRETS_DIR_OWNERS="root nobody"\n')
        r = ops(env, "sync", "--boot")
        assert r.returncode == 0, r.stderr
    finally:
        os.chown(d, 0, 0); d.chmod(0o755)
