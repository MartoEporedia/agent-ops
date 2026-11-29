# Secret stores

`ops-secrets` keeps each env file as **one secret** (the whole file is the value) and writes
the files on disk from it: at boot (`ops-secrets-sync.service`, before docker) and after every
`ops env-set|env-unset`. Reads use the machine's own identity; writes use a second identity
whose credential only root can read. Grant each the minimum below. Names follow
`OPS_SECRETS_NAME` (default `{env}-env`).

## OCI Vault (`oci`)
- Reader: instance principal. Dynamic group with the instance, policy
  `allow dynamic-group <dg> to read secret-family in compartment <c>`.
- Writer: an IAM user with an API key in `/etc/ops/oci/config` (`OCI_WRITER_CONFIG`), policy
  `allow group <g> to use secrets in compartment <c> where target.secret.name = /*-env/` and
  `use keys` on the vault's encryption key.
- Secrets must exist before the first write (create them with Terraform); limit 25 KB.

## AWS Secrets Manager (`aws_sm`, recommended on AWS)
- Reader: instance profile with `secretsmanager:GetSecretValue` on
  `arn:aws:secretsmanager:<region>:<account>:secret:*-env-*` (and `kms:Decrypt` if you use a
  customer key).
- Writer: profile `ops-writer` in `/etc/ops/aws/{config,credentials}` with
  `secretsmanager:PutSecretValue` on the same ARNs. Prefer a role assumed with short-lived
  credentials over a long-lived access key.
- 64 KB per secret, versioned.

## AWS SSM Parameter Store (`aws_ssm`)
- Reader: `ssm:GetParameter` on `arn:aws:ssm:<region>:<account>:parameter/ops/*` + `kms:Decrypt`.
- Writer: `ssm:PutParameter` on the same ARNs + `kms:Encrypt`.
- SecureString, 4 KB per env file (standard) or 8 KB with `OPS_SSM_TIER=Advanced` (paid):
  larger files are refused before writing.

## Google Secret Manager (`gcp`)
- Reader: the VM's service account with `roles/secretmanager.secretAccessor` on the secrets;
  gcloud uses metadata credentials (no login) with its config in `GCP_READER_CONFIG`.
- Writer: `GCP_WRITER_SA` with `roles/secretmanager.secretVersionAdder`, impersonated by the VM
  service account (`roles/iam.serviceAccountTokenCreator` on the writer SA). No key file.
- 64 KB per version.

## Azure Key Vault (`azure`)
- Reader: the VM's managed identity with **Key Vault Secrets User** on the vault
  (`az login --identity`, config in `AZURE_READER_CONFIG`).
- Writer: a service principal with **Key Vault Secrets Officer**, logged in once by root into
  `AZURE_WRITER_CONFIG` (`AZURE_CONFIG_DIR=/etc/ops/azure az login --service-principal ...`).
- Names allow only `[0-9a-zA-Z-]`: other characters become `-`. 25 KB per secret.

## Outside EC2
Set `AWS_READER_PROFILE` (with `AWS_READER_CONFIG`/`AWS_READER_CREDENTIALS`) to read with an
explicit read-only profile instead of the instance profile, e.g. IAM Roles Anywhere.

## What has been tested
All backends are covered by tests against fake CLIs (round trip, reader/writer split, no value in
argv, size limits). `aws_sm` and `aws_ssm` also ran against a real account (check, boot sync,
keys, set, unset). `oci`, `gcp` and `azure` have not run against real accounts yet: try
`sudo ops env-check` on a test secret before relying on one.
