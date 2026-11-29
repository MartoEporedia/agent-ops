# Go binaries: release builds (no test hooks), and the test build used by the bats suite.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath -buildvcs=false

.PHONY: build test-bin test clean
build:
	@mkdir -p build
	for arch in amd64 arm64; do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o build/ops-linux-$$arch ./cmd/ops || exit 1; \
	done
	cd build && sha256sum ops-linux-* > SHA256SUMS 2>/dev/null || shasum -a 256 ops-linux-* > SHA256SUMS

test-bin:
	@mkdir -p build
	CGO_ENABLED=0 GOOS=linux go build $(GOFLAGS) -tags testhooks -o build/ops-test ./cmd/ops

test: test-bin
	go vet ./...
	go test ./...

clean:
	rm -rf build
