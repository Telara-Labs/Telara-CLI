.PHONY: build test pollguard lint release-dry-run

BIN_NAME = telara
LDFLAGS = -X gitlab.com/telara-labs/telara-cli/services/cli/internal/version.Version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev) \
          -X gitlab.com/telara-labs/telara-cli/services/cli/internal/version.Commit=$(shell git rev-parse --short HEAD 2>/dev/null || echo none) \
          -X gitlab.com/telara-labs/telara-cli/services/cli/internal/version.Date=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)

build:
	cd services/cli && go build -ldflags "$(LDFLAGS)" -o ../../bin/$(BIN_NAME) ./cmd/server

test: pollguard
	cd services/cli && go test ./...

# The poll guard is its own module (TENG-4222): it needs the private
# telara-utilities pollguard module, which the public release CI cannot fetch.
pollguard:
	cd services/cli/pollguardcheck && GOWORK=off go test -count=1 ./...

lint:
	cd services/cli && golangci-lint run ./...

release-dry-run:
	goreleaser release --snapshot --clean
