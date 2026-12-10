# agent-ops scanner: ops-scan with the "registries" target, for hosts you do not own
# (ECS Fargate scheduled task, OCI container instance). Build from the repository root:
#   docker buildx build --platform linux/arm64 -f deploy/fargate/Dockerfile -t agent-ops-scanner .
# WITH_OCI=1 adds the OCI CLI (only needed for the ocir backend, i.e. when running in OCI).
# Base images pinned by digest; bump them together with the versions in the comments.

# golang:1.27-alpine (1.27.5)
FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS build
WORKDIR /src
COPY go.mod go.sum* ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/ops ./cmd/ops

# aquasec/trivy:0.76.2 (Alpine 3.24)
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
ARG WITH_OCI=0
ARG OCI_CLI_VERSION=3.98.0
# apk upgrade: the scanner should not ship the CVEs it reports (the base image lags behind
# Alpine's security fixes between trivy releases)
RUN apk upgrade --no-cache \
 && apk add --no-cache bash jq curl coreutils findutils aws-cli \
 && if [ "$WITH_OCI" = 1 ]; then \
      apk add --no-cache python3 py3-pip \
      && pip3 install --no-cache-dir --break-system-packages "oci-cli==${OCI_CLI_VERSION}"; \
    fi
COPY --from=build /out/ops /usr/local/sbin/ops
COPY bin/ops-scan bin/ops-notify /usr/local/sbin/
COPY lib/registry /usr/local/lib/agent-ops/registry
COPY lib/scan /usr/local/lib/agent-ops/scan
COPY deploy/fargate/ops-scan-task /usr/local/bin/ops-scan-task
RUN chmod 0755 /usr/local/sbin/ops /usr/local/sbin/ops-scan /usr/local/sbin/ops-notify /usr/local/bin/ops-scan-task \
 && chmod -R a+rX /usr/local/lib/agent-ops
ENTRYPOINT ["/usr/local/bin/ops-scan-task"]
