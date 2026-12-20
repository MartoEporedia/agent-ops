# agent-ops scanner on ECS Fargate

A nightly ECS Fargate task that answers *do the images we ship have known HIGH/CRITICAL
vulnerabilities today?* It runs `ops-scan` with the `registries` target
([docs/registries.md](../../docs/registries.md)) on the newest tagged images of your ECR
repositories (and optionally GHCR). It keeps its state and dated reports in S3 and sends a
per-image summary to Telegram or a webhook.

It only **reads** your registries: no host, no docker daemon, no changes anywhere.

```
EventBridge Scheduler ──RunTask──► Fargate task (ops-scan-task)
                                    │  1. state from S3: last night's findings, SBOM cache
                                    │  2. ECR / GHCR: newest tagged images, by digest
                                    │  3. trivy: new digests → SBOM, every SBOM → CVEs
                                    │  4. state + reports/<date>/ back to S3
                                    └► 5. summary → Telegram / webhook, full list → CloudWatch
```

## What the stack creates

`cloudformation.yaml`, one stack per account and region:

| Resource | |
|---|---|
| ECR repository `<stack>-scanner` | the scanner image (immutable tags, last 10 kept) |
| S3 bucket | `scan/state/` (reports, KEV, SBOM cache), `scan/reports/<date>/` (kept 180 days). Encrypted, private, TLS only, versioned; **kept** when the stack is deleted |
| ECS cluster, task definition | 1 vCPU / 2 GB / 40 GB ephemeral by default, ARM64 |
| Task role | ECR read-only (`EcrRepositories` pattern), its own S3 prefix |
| Execution role | pulls the image, writes logs, reads only the secrets you pass |
| Security group | no inbound, outbound 443 only |
| EventBridge schedule | `cron(40 3 * * ? *)` Europe/Rome by default |
| Log group `/ecs/<stack>` | 90 days |

## Deploy

```sh
REGION=eu-west-1 STACK=registry-scan
# 1. the stack (VPC and subnets: private with NAT/endpoints, or public with AssignPublicIp=ENABLED)
aws cloudformation deploy --region $REGION --stack-name $STACK \
  --template-file deploy/fargate/cloudformation.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides VpcId=vpc-... SubnetIds=subnet-a,subnet-b ImageTag=v1

# 2. the scanner image into the stack's ECR repository: the released one, verified, or
#    your own build (below). ARM64 by default: the platform must match Architecture.
REPO=$(aws cloudformation describe-stacks --region $REGION --stack-name $STACK \
  --query "Stacks[0].Outputs[?OutputKey=='RepositoryUri'].OutputValue" --output text)
aws ecr get-login-password --region $REGION | docker login -u AWS --password-stdin ${REPO%%/*}
V=v0.2.0   # an agent-ops release
# cosign 3.x: the signature is a Sigstore bundle attached as an OCI referrer (cosign 2.x reports "no signatures found")
cosign verify ghcr.io/martoeporedia/agent-ops-scanner:$V \
  --certificate-identity-regexp '^https://github.com/MartoEporedia/agent-ops/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker pull --platform linux/arm64 ghcr.io/martoeporedia/agent-ops-scanner:$V
docker tag ghcr.io/martoeporedia/agent-ops-scanner:$V $REPO:v1 && docker push $REPO:v1
#    or build it yourself, from the repository root (WITH_OCI=1 adds the OCI CLI):
#    docker buildx build --platform linux/arm64 -f deploy/fargate/Dockerfile -t $REPO:v1 --push .

# 3. a first run now, instead of waiting for the night
aws ecs run-task --region $REGION --cluster <Cluster output> --launch-type FARGATE \
  --task-definition <TaskDefinition output> \
  --network-configuration 'awsvpcConfiguration={subnets=[subnet-a],securityGroups=[<SecurityGroup output>],assignPublicIp=ENABLED}'
aws logs tail /ecs/$STACK --region $REGION --follow
```

Tags are immutable: to update the scanner, push it with a new tag and redeploy with
`ImageTag=v2`. The released image has an SBOM and a provenance attestation as well
(`gh attestation verify oci://ghcr.io/martoeporedia/agent-ops-scanner:$V --repo MartoEporedia/agent-ops`).

### Notifications and GHCR (optional)

Secrets live in Secrets Manager and reach the task as environment variables. The
entrypoint moves them into root-only files and removes them from the environment before
anything else runs.

```sh
aws secretsmanager create-secret --name registry-scan/notify \
  --secret-string '{"TELEGRAM_BOT_TOKEN":"...","TELEGRAM_CHAT_ID":"..."}'   # or {"OPS_WEBHOOK_URL":"https://..."}
aws secretsmanager create-secret --name registry-scan/ghcr --secret-string 'ghp_...'  # read:packages
# then: NotifyKind=telegram NotifySecretArn=<arn>  Registries="ecr ghcr" GhcrOwners=orgs/my-org GhcrTokenSecretArn=<arn>
```

### Dependency-Track (optional)

Every SBOM is also uploaded to a Dependency-Track server, once per SBOM (see
[docs/registries.md](../../docs/registries.md#dependency-track-optional)). The task can only
reach port 443, so the API server must be on `https://` at 443, reachable from the subnets.

```sh
aws secretsmanager create-secret --name registry-scan/dtrack --secret-string 'odt_...'  # BOM_UPLOAD + PROJECT_CREATION_UPLOAD
# then: DtrackUrl=https://dtrack.example.com DtrackKeySecretArn=<arn>
```

A failed upload shows as `WARNING export:dtrack ...` in the summary; the scan is unaffected.

### What to scan

- `EcrRepositories` narrows the IAM policy (e.g. `prod/*`). Set `RegistryInclude` to match
  it: a repository the task can list but not read makes the whole ECR listing fail (it is
  reported, never silently skipped).
- `RegistryLatest` (default 1) is the number of newest tagged images per repository.

Every other `OPS_SCAN_*` setting of [docs/registries.md](../../docs/registries.md) can be
added to the task definition as an environment variable. The entrypoint turns `OPS_*`
variables into `/etc/ops/ops.conf` and refuses values with quotes or newlines.
`OPS_TASK_ACCEPTED` takes an accepted-risks TSV, as `/etc/ops/accepted-risks.tsv` does on a
host.

## Reading the results

- **Summary**, notified and at the end of the log:
  `<image>: 3 critical, 6 high, 9 with a fix, KEV: CVE-...`, plus `NOT SCANNED` lines for
  anything that could not be listed or pulled.
- **The whole scan as one page**: `s3://<bucket>/scan/reports/<date>/report.html` (fix
  first, per image, new and fixed since the previous night, coverage, history: the state
  keeps `history.jsonl`, one line per night, about a year). It is a static page
  without scripts: `aws s3 cp` it, or share it with `aws s3 presign` (the link expires).
- **Full list**: `ops cve` in the log, and `cve.jsonl`, `coverage.txt` and `inventory.txt`
  in the same folder. This is also what an agent (the daily
  report, or an LLM on Bedrock) should read.

If the state cannot be read from S3, the task scans nothing and **fails**: a scan without
last night's findings could make an unreachable registry look clean.

## Costs

In eu-west-1, on-demand (November 2026 price list): 1 vCPU + 2 GB ARM64 is about $0.04
per hour. A nightly run takes about a minute (the SBOM cache means an image is pulled once
a month), so compute is **cents per month**. S3, logs and the scanner image cost cents
too. What can cost more is pulling layers through a **NAT gateway** from private subnets:
add VPC endpoints for `ecr.api`, `ecr.dkr`, `logs` and the S3 gateway endpoint (free).

## Delete

```sh
aws cloudformation delete-stack --region $REGION --stack-name $STACK
# the ECR repository must be empty first: aws ecr delete-repository --force --repository-name <stack>-scanner
# the state bucket is kept on purpose (versioned): empty and delete it when you no longer need the reports
```

## Tested

- `tests/ops-scan-task.bats`: config from the environment, quote refusal, secrets out of
  the environment, state in and out of S3, no scan without state, summary with and without
  coverage errors, Dependency-Track warnings.
- A real deployment in eu-west-1 (December 2026): the stack is created cleanly, the task
  scans ECR with its role (an ARM64-only index included), the second night reuses the
  SBOMs, and replaces the one of a superseded tag.
- **Not yet with real notifications or GHCR from Fargate** (both are covered by the stub
  tests; GHCR itself was checked from a workstation).
