# Test image: the same tools as the Ubuntu 24.04 servers agent-ops targets.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends bats jq python3 python3-pytest shellcheck openssl procps iproute2 git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
