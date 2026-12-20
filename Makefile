# Go binaries: release builds (no test hooks), and the test build used by the bats suite.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath -buildvcs=false

.PHONY: build test-bin test clean
build:
	@mkdir -p build
	for arch in amd64 arm64; do for c in ops ops-logscan ops-watch ops-secrets; do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o build/$$c-linux-$$arch ./cmd/$$c || exit 1; \
	done; done
	cd build && (sha256sum ops-linux-* ops-logscan-linux-* ops-watch-linux-* ops-secrets-linux-* > SHA256SUMS 2>/dev/null || shasum -a 256 ops-linux-* ops-logscan-linux-* ops-watch-linux-* ops-secrets-linux-* > SHA256SUMS)

test-bin:
	@mkdir -p build
	CGO_ENABLED=0 GOOS=linux go build $(GOFLAGS) -tags testhooks -o build/ops-test ./cmd/ops
	CGO_ENABLED=0 GOOS=linux go build $(GOFLAGS) -o build/ops-logscan-test ./cmd/ops-logscan
	CGO_ENABLED=0 GOOS=linux go build $(GOFLAGS) -o build/ops-secrets-test ./cmd/ops-secrets

test: test-bin
	GOOS=linux go vet ./...
	go test ./internal/...
	CGO_ENABLED=0 GOOS=linux go test -c -o build/ops-watch.test ./cmd/ops-watch

clean:
	rm -rf build

.PHONY: brief
brief:
	@mkdir -p build
	node brief/test.js
	node brief/build.js > build/agent-ops-brief.html
