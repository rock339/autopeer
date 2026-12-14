GO ?= go
BIN := bin
LINT ?= golangci-lint

# Build metadata injected through -ldflags. COMMIT falls back to "unknown"
# outside a git checkout, which is exactly what `-version` reports.
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS ?= -s -w \
	-X dn42-autopeer/internal/version.Version=$(VERSION) \
	-X dn42-autopeer/internal/version.Commit=$(COMMIT) \
	-X dn42-autopeer/internal/version.Date=$(BUILD_DATE)

.PHONY: all build release test lint fmt vet bird-check demo drill quickstart clean

all: lint test build

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/autopeer ./cmd/autopeer
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/control ./cmd/control
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/agent ./cmd/agent
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/dn42ctl ./cmd/dn42ctl

# Cross-compiled linux/amd64 + linux/arm64 artifacts with SHA256SUMS.
release:
	./scripts/release.sh

test:
	$(GO) test ./...

test-bird:
	BIRD=$${BIRD:-bird} $(GO) test ./internal/render/bird -run TestRenderedConfigParses -v

lint:
	$(LINT) run ./...

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

bird-check:
	./scripts/bird-check.sh

demo:
	./scripts/demo.sh

# 单二进制 + SQLite 开箱启动（首次打开 / 完成管理员初始化）。
quickstart:
	./scripts/quickstart.sh

# Backup -> restore -> reconcile drill against a throwaway instance.
drill:
	./scripts/drill.sh

clean:
	rm -rf $(BIN)
