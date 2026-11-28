#!/usr/bin/env python3
"""Fake oci / aws / gcloud / az CLIs for the ops-secrets tests.

Secrets live as files in $FAKE_STORE/<name>; every argv is appended to $FAKE_LOG
(so tests can assert that no value ever appears on a command line) together with
the identity the call ran with (reader or writer)."""
import base64, json, os, sys
from pathlib import Path

store = Path(os.environ["FAKE_STORE"]); store.mkdir(exist_ok=True)
tool = Path(sys.argv[0]).name
args = sys.argv[1:]


def opt(name):
    for i, a in enumerate(args):
        if a == name:
            return args[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def key(name):
    return store / name.replace("/", "%2F")


def ident():
    if tool == "oci":
        return "writer" if "--config-file" in args else "reader"
    if tool == "aws":
        return "writer" if os.environ.get("AWS_PROFILE") else "reader"
    if tool == "gcloud":
        return "writer" if any(a.startswith("--impersonate-service-account") for a in args) else "reader"
    if tool == "az":
        return "writer" if "writer" in os.environ.get("AZURE_CONFIG_DIR", "") else "reader"


with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({"tool": tool, "id": ident(), "argv": args}) + "\n")


def fail(msg, code=1):
    sys.stderr.write(msg + "\n"); sys.exit(code)


def readfile(uri):
    return Path(uri.removeprefix("file://")).read_bytes()


def need_writer():
    if ident() != "writer":
        fail("AccessDenied: reader identity cannot write")


if tool == "oci":
    if args[2:5] == ["vault", "secret", "list"]:
        n = opt("--name")
        print(json.dumps({"data": [{"id": "ocid." + n}] if key(n).exists() else []}))
    elif args[2:5] == ["secrets", "secret-bundle", "get"]:
        n = opt("--secret-id").removeprefix("ocid.")
        print(json.dumps({"data": {"secret-bundle-content": {"content": base64.b64encode(key(n).read_bytes()).decode()}}}))
    elif args[2:5] == ["vault", "secret", "update-base64"]:
        need_writer()
        body = json.loads(readfile(opt("--from-json")))
        key(body["secretId"].removeprefix("ocid.")).write_bytes(base64.b64decode(body["secretContentContent"]))
        print(json.dumps({"data": {"current-version-number": 2}}))
elif tool == "aws":
    if "get-secret-value" in args:
        k = key(opt("--secret-id"))
        if not k.exists(): fail("An error occurred (ResourceNotFoundException)", 254)
        print(json.dumps({"SecretString": k.read_text()}))
    elif "put-secret-value" in args:
        need_writer(); key(opt("--secret-id")).write_bytes(readfile(opt("--secret-string")))
        print(json.dumps({"VersionId": "v2"}))
    elif "get-parameter" in args:
        k = key(opt("--name"))
        if not k.exists(): fail("An error occurred (ParameterNotFound)", 254)
        print(json.dumps({"Parameter": {"Value": k.read_text()}}))
    elif "put-parameter" in args:
        need_writer(); key(opt("--name")).write_bytes(readfile(opt("--value")))
        print(json.dumps({"Version": 2}))
elif tool == "gcloud":
    if args[:3] == ["secrets", "versions", "access"]:
        k = key(opt("--secret"))
        if not k.exists(): fail("NOT_FOUND: Secret not found")
        Path(opt("--out-file")).write_bytes(k.read_bytes())
    elif args[:3] == ["secrets", "versions", "add"]:
        need_writer(); key(args[3]).write_bytes(Path(opt("--data-file")).read_bytes())
        print("projects/p/secrets/x/versions/7")
elif tool == "az":
    if args[:2] == ["login", "--identity"]:
        d = Path(os.environ["AZURE_CONFIG_DIR"]); d.mkdir(parents=True, exist_ok=True)
        (d / "azureProfile.json").write_text("{}")
    elif args[:3] == ["keyvault", "secret", "show"]:
        k = key(opt("--name"))
        if not k.exists(): fail("(SecretNotFound) not found")
        print(json.dumps({"value": k.read_text()}))
    elif args[:3] == ["keyvault", "secret", "set"]:
        need_writer(); key(opt("--name")).write_bytes(Path(opt("--file")).read_bytes())
        print(json.dumps({"id": "https://v.vault.azure.net/secrets/x/abc123"}))
