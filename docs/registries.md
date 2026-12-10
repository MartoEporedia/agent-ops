# Scanning registries: ECR, GHCR, OCIR

`ops-scan` can scan the images in your registries, not only the containers running on the
host. This is the target to use where there is no host of yours to scan, e.g. a scheduled
task on **ECS Fargate** or an **OCI container instance**, and it answers a different
question: *do the builds we ship have known vulnerabilities today?* Most of those CVEs are
published after the build passed CI.

```sh
# /etc/ops/ops.conf
OPS_SCAN_TARGETS="registries"          # or "host images registries" on a server
OPS_SCAN_REGISTRIES="ecr ghcr"         # ocir only when running inside OCI
```

The findings land in the same reports as the host scan, so `ops cve`, `ops scan-errors`
and `ops inventory` (and the daily report) need nothing new. A finding reads
`image:<host>/<repository>:<tag>`.

## What is scanned

For every repository, the newest `OPS_SCAN_REGISTRY_LATEST` (default 1) **tagged** images,
by push or creation time. Untagged images (CI leftovers, the children of multi-arch
indexes) are skipped. Images are pulled **by digest**, straight from the registry
(`trivy image --image-src remote`, no docker daemon).

A multi-arch index without the requested platform (an image built only for ARM, say) is
scanned with the other one (linux/arm64 ↔ linux/amd64) rather than reported as an error.

| Setting | Default | |
|---|---|---|
| `OPS_SCAN_REGISTRY_LATEST` | 1 | tagged images per repository (1-99) |
| `OPS_SCAN_REGISTRY_INCLUDE` | all | regex on `host/repository`, e.g. `/(api|web)$` |
| `OPS_SCAN_REGISTRY_EXCLUDE` | none | regex on `host/repository` |
| `OPS_SCAN_REGISTRY_PLATFORM` | trivy's default (linux/amd64) | platform to pick from multi-arch images |
| `OPS_SCAN_SBOM_DAYS` | 30 | an image is pulled again after this many days |
| `OPS_SCAN_SBOM_DIR` | `/var/lib/ops/sbom` | SBOM cache (0700) |

### The SBOM cache: an image is downloaded once

A digest never changes, so its package list never changes either: only the vulnerability
database does. The first time a digest is seen, `ops-scan` pulls it and keeps a CycloneDX
SBOM in `OPS_SCAN_SBOM_DIR`. Every following night it scans that SBOM against the
fresh database (`trivy sbom`), which takes seconds and downloads nothing.

- An SBOM is regenerated after `OPS_SCAN_SBOM_DAYS`, so that improvements in trivy's package
  detection reach old images too. If regenerating fails, the old SBOM is still used.
- SBOMs of digests that are no longer listed (deleted, or superseded by a newer tag) are
  removed, except after a night in which a registry could not be listed.

This also keeps the cost low: on AWS the expensive part of a nightly scan is moving
images through a NAT gateway, not the compute (see [Costs](#costs)).

### Failures never look like fixes

As for host and container scans:

- a registry that cannot be listed (expired token, missing permission) is reported as
  `ERROR registry:<name>` in `coverage.txt` and **all** its findings from the previous
  scan are kept, so `ops cve` shows the warning and the old lines;
- an image that cannot be pulled is retried once with a longer timeout (15m, then 30m);
  if it still fails, its previous findings are kept and coverage says so.

## Credentials

Registry credentials are written, for the duration of the scan only, to a docker config in
the run's private temp directory (0600, deleted on exit), with **one entry per registry
host**. They are never put on a command line or in the environment, and trivy sends each
of them only to its own registry. (Trivy's `TRIVY_USERNAME`/`TRIVY_PASSWORD` would send the
same credentials to every registry an image refers to.)

### ecr: Amazon ECR

Credentials come from the AWS CLI default chain: the **task role** on ECS/Fargate, the
instance profile on EC2, `AWS_PROFILE` elsewhere. No keys in files.

```sh
OPS_SCAN_ECR_REGION=eu-west-1          # default: AWS_REGION / AWS_DEFAULT_REGION
```

Minimum IAM policy (read-only):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*" },
    { "Effect": "Allow",
      "Action": ["ecr:DescribeRepositories", "ecr:DescribeImages",
                 "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
      "Resource": "arn:aws:ecr:eu-west-1:123456789012:repository/*" }
  ]
}
```

Narrow `Resource` to the repositories you want scanned. Repositories the role cannot
describe make the whole listing fail (`ERROR registry:ecr`), so prefer narrowing the
policy together with `OPS_SCAN_REGISTRY_INCLUDE`.

### ghcr: GitHub Container Registry

```sh
OPS_SCAN_GHCR_OWNERS="orgs/my-org users/my-user"   # GitHub API path of each owner
OPS_SCAN_GHCR_TOKEN_FILE=/etc/ops/ghcr.token        # root-only, 0600
```

The token needs `read:packages`. GitHub Packages accepts **personal access tokens
(classic)**. Use a dedicated machine account with read access only to the packages to
scan. The token reaches the GitHub API through a header file, never through argv.
Repositories are listed through `api.github.com` (`OPS_SCAN_GHCR_API` for GitHub
Enterprise).

### ocir: OCI Container Registry (inside OCI)

Only when `ops-scan` runs inside OCI. It uses the **instance principal** (compute) or the
**resource principal** (container instances, functions), so there are no API keys or auth
tokens to rotate.

```sh
OPS_SCAN_OCIR_COMPARTMENT=ocid1.compartment.oc1..xxxx   # its sub-compartments too
OPS_SCAN_OCIR_HOST=fra.ocir.io                          # the region's registry host
OPS_SCAN_OCIR_AUTH=instance_principal                   # or resource_principal
```

Put the instance in a dynamic group and allow it to read the repositories:

```
Allow dynamic-group agent-ops-scan to read repos in compartment <name>
```

`ops-scan` lists the images with `oci artifacts container image list`, then asks the
registry for a short-lived token for the same principal
(`https://<host>/20180419/docker/token`) and logs in as `BEARER_TOKEN`.

## Dependency-Track (optional)

[Dependency-Track](https://dependencytrack.org) keeps an inventory of components and checks
it again whenever a new advisory comes out, without scanning the image again. `ops-scan`
already has a CycloneDX SBOM for every registry image, so it can feed it:

```sh
# /etc/ops/ops.conf
OPS_DTRACK_URL=https://dtrack.example.com      # the API server
OPS_DTRACK_KEY_FILE=/etc/ops/dtrack.key        # default; root-only, one line
```

- Every SBOM becomes project `host/repo`, version `tag` (`autoCreate`, `isLatest` on creation)
  through `POST /api/v1/bom`. The API key needs **BOM_UPLOAD**, plus
  **PROJECT_CREATION_UPLOAD** to create the projects.
- An SBOM is sent **once**: `dtrack.sent` in the SBOM directory remembers the SBOM hash and
  label; a new digest, or an SBOM regenerated after `OPS_SCAN_SBOM_DAYS`, is sent again.
- The key is read from the file and passed to curl as a **header file**, never on the command
  line. `https://` is required; `http://` only to `localhost` or a single-label host (a
  container network).
- A failed upload is a `WARN export:dtrack` line in the coverage (and in the Fargate summary),
  never an image "not scanned": the findings of the night are unaffected, and the upload is
  retried the next night.
- Only registry images: running containers and the host have no SBOM in the cache.

## Running it on Fargate

`deploy/fargate/` has everything needed: the scanner image, an entrypoint that keeps the state
in S3, and a CloudFormation stack (scheduled task, read-only roles, encrypted bucket). See
[deploy/fargate/README.md](../deploy/fargate/README.md). The same image with `WITH_OCI=1` runs
the ocir backend on an OCI container instance.

## Costs

The scan itself is cheap: a task with 2 vCPU and 4 GB on Fargate ARM costs about $0.08 per
hour in eu-west-1 (on-demand price list, November 2026), and with the SBOM cache a nightly
run takes minutes. What can cost more is moving images: from a private subnet, image
layers go through the **NAT gateway** and are billed per GB processed. Use **VPC
endpoints** for ECR (`ecr.api`, `ecr.dkr`) and the **S3 gateway endpoint** (free), where the
layers actually live. The SBOM cache means an image is downloaded about once a month, not
every night.

For comparison, Amazon Inspector charges per image scanned on push and per automatic
rescan. It is a good source of findings on ECR. `ops-scan` covers ECR, GHCR and OCIR with
one set of reports, and what comes on top of either one is the agent: it triages the
findings and proposes the fixes.

## What is tested, and how

`tests/ops-scan-registries.bats` runs `ops-scan` against stub `aws`, `curl`, `oci` and
`trivy`. It covers listing and labels for each backend, include/exclude, credentials
(per host, never in argv, removed after the run), the SBOM cache and its expiry, and
carry-over on listing and pull failures, and the Dependency-Track upload (once per SBOM,
key only in a header file, failures as warnings, retried). The stubs reproduce the JSON shapes of the real
APIs, so they cannot catch a change in the real services.

Checked against real services (December 2026, trivy 0.76.2):

- **GHCR**: private images of a user account listed and pulled with a token through the
  per-host docker config. The findings from the SBOM rescan were **identical** to a direct
  `trivy image` scan of the same digest (58 of 58). The second night reused the SBOM
  without pulling again. An arm64-only image is what showed the need for the platform
  fallback above.
- **Dependency-Track 4.14.8** (local, December 2026): `ops-scan` with a real trivy SBOM and
  the real curl, four nights. The project `host/repo` was created with version `v1`; the
  second night sent nothing; a new tag created `v2`, marked latest, with all 16 components;
  a wrong key gave `WARN ... 401` and the scan went on. Not yet against a server reached
  over https from Fargate.
- **ECR**, from a Fargate task with its task role (deploy/fargate, eu-west-1): two
  repositories listed, an ARM64-only index included, SBOMs reused on the second run.
- **OCIR**: not yet checked against the real service. The token endpoint and the
  `BEARER_TOKEN` login are the least certain part: check them with
  `OPS_SCAN_TARGETS=registries OPS_SCAN_REGISTRIES=ocir` on an instance before relying on them.
