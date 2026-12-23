PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
BUILD_EPOCH := $(shell date -u +%s)
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
OFFICIAL_SITE := $(shell if [ -r site.txt ]; then cat site.txt; elif [ -n "$${OFFICIAL_SITE:-}" ]; then echo "$${OFFICIAL_SITE}"; else sed -n 's/^official_site:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]'; fi)
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64

TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
BINDIR := $(PROJECT_TMP_DIR)/go/bin
RELDIR := $(PROJECT_TMP_DIR)/go/release
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build
DOCKER_MEM ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(PROJECT_NAME)

LDFLAGS := -s -w -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)' -X 'main.ProjectName=$(PROJECT_NAME)' -X 'main.ProjectOrg=$(PROJECT_ORG)' -X 'main.InternalName=$(INTERNAL_NAME)'
DEBUG_LDFLAGS := -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)' -X 'main.ProjectName=$(PROJECT_NAME)' -X 'main.ProjectOrg=$(PROJECT_ORG)' -X 'main.InternalName=$(INTERNAL_NAME)'
DEBUG_GCFLAGS := all=-N -l

GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n') \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v $(PWD):/app -v $(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR) \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod \
	-v $(GO_BUILD):/usr/local/share/go/cache -w /app \
	-e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod \
	-e GOCACHE=/usr/local/share/go/cache -e CGO_ENABLED=0 \
	-e GOFLAGS=-buildvcs=false
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest

.DEFAULT_GOAL := help
.PHONY: build release docker test clean help

build: clean
	@mkdir -p $(BINDIR) $(GO_CACHE) $(GO_BUILD)
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c 'set -eu; go mod tidy; go mod download; HOST_OS=$$(go env GOOS); HOST_ARCH=$$(go env GOARCH); GOOS=$$HOST_OS GOARCH=$$HOST_ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME) ./src; GOOS=$$HOST_OS GOARCH=$$HOST_ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli ./src/client; for platform in $(PLATFORMS); do OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; if [ "$$OS" = windows ]; then EXT=.exe; fi; GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; done'

release:
	@mkdir -p $(RELDIR) $(GO_CACHE) $(GO_BUILD)
	@find $(RELDIR) -mindepth 1 -maxdepth 1 -exec rm -r -- {} +
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c 'set -eu; go mod tidy; go mod download; for platform in $(PLATFORMS); do OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; if [ "$$OS" = windows ]; then EXT=.exe; fi; GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; done'
	@printf '%s\n' '$(VERSION)' > $(RELDIR)/version.txt
	@tar --exclude=.git --exclude=.github --exclude=.gitea --exclude=.forgejo \
		--exclude='.claude/settings.local.json' --exclude='.claude/*.lock' \
		--exclude='.claude/backups' --exclude='.claude/cache' \
		--exclude='.claude/history.jsonl' --exclude='.cursor/settings.json' \
		--exclude='.windsurf/settings.json' --exclude='CLAUDE.local.md' \
		--exclude='./volumes' --exclude=binaries --exclude=releases --exclude='*.tar.gz' \
		-czf $(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz .
	@cd $(RELDIR) && sha256sum $$(find . -maxdepth 1 -type f ! -name 'sha256.txt' ! -name 'sha512.txt' -printf '%f\n' | sort) > sha256.txt && sha512sum $$(find . -maxdepth 1 -type f ! -name 'sha256.txt' ! -name 'sha512.txt' -printf '%f\n' | sort) > sha512.txt

docker:
	@docker buildx build -f docker/Dockerfile --load \
		--build-arg VERSION="$(VERSION)" --build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" --build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg PROJECT_NAME="$(PROJECT_NAME)" --build-arg PROJECT_ORG="$(PROJECT_ORG)" \
		--build-arg INTERNAL_NAME="$(INTERNAL_NAME)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		--label "maintainer=$(PROJECT_ORG)" \
		--label "org.opencontainers.image.vendor=$(PROJECT_ORG)" \
		--label "org.opencontainers.image.authors=$(PROJECT_ORG)" \
		--label "org.opencontainers.image.title=$(PROJECT_NAME)" \
		--label "org.opencontainers.image.base.name=$(PROJECT_NAME)" \
		--label "org.opencontainers.image.description=$(PROJECT_NAME) - standard image (alpine)" \
		--label "org.opencontainers.image.url=https://github.com/$(PROJECT_ORG)/$(PROJECT_NAME)" \
		--label "org.opencontainers.image.source=https://github.com/$(PROJECT_ORG)/$(PROJECT_NAME)" \
		--label "org.opencontainers.image.documentation=https://github.com/$(PROJECT_ORG)/$(PROJECT_NAME)" \
		--label "org.opencontainers.image.vcs-type=Git" \
		--label "org.opencontainers.image.licenses=MIT" \
		--label "org.opencontainers.image.created=$(BUILD_DATE)" \
		--label "org.opencontainers.image.version=$(VERSION)" \
		--label "org.opencontainers.image.schema-version=$(VERSION)" \
		--label "org.opencontainers.image.revision=$(COMMIT_ID)" \
		--label "com.github.containers.toolbox=false" \
		--annotation "manifest:maintainer=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.vendor=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.authors=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.title=$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.base.name=$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.description=$(PROJECT_NAME) - standard image (alpine)" \
		--annotation "manifest:org.opencontainers.image.url=https://github.com/$(PROJECT_ORG)/$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.source=https://github.com/$(PROJECT_ORG)/$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.documentation=https://github.com/$(PROJECT_ORG)/$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.vcs-type=Git" \
		--annotation "manifest:org.opencontainers.image.licenses=MIT" \
		--annotation "manifest:org.opencontainers.image.created=$(BUILD_DATE)" \
		--annotation "manifest:org.opencontainers.image.version=$(VERSION)" \
		--annotation "manifest:org.opencontainers.image.schema-version=$(VERSION)" \
		--annotation "manifest:org.opencontainers.image.revision=$(COMMIT_ID)" \
		--annotation "manifest:com.github.containers.toolbox=false" \
		-t $(REGISTRY):$(VERSION) -t $(REGISTRY):latest .
	@tests/image_contract.sh $(REGISTRY):$(VERSION)

test:
	@mkdir -p $(GO_CACHE) $(GO_BUILD)
	@$(GO_DOCKER) sh -c 'set -eu; mkdir -p "$${TMPDIR:-$(HOME)/.local/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)/runs"; COVDIR=$$(mktemp -d "$${TMPDIR:-$(HOME)/.local/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)/runs/$(INTERNAL_NAME)-XXXXXX"); trap '\''rm -r -- "$$COVDIR"'\'' EXIT; go mod download; go vet ./...; staticcheck ./...; GOMEMLIMIT=4GiB govulncheck ./...; if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh; shfmt -d -i 2 -ci tests/*.sh; fi; mkdir -p "$$COVDIR/data"; TMPDIR="$$COVDIR" go test -v -cover ./... -args -test.gocoverdir="$$COVDIR/data"; go tool covdata textfmt -i="$$COVDIR/data" -o="$$COVDIR/coverage.out"; COVERAGE=$$(go tool cover -func="$$COVDIR/coverage.out" | awk '\''/^total:/ {gsub("%", "", $$3); print $$3}'\''); printf "Total coverage: %s%% (minimum 60%%)\n" "$$COVERAGE"; awk -v coverage="$$COVERAGE" '\''BEGIN { if (coverage < 60) exit 1 }'\'''
	@bash "$(PWD)/tests/run_tests.sh"

clean:
	@for target in "$(BINDIR)" "$(RELDIR)"; do if [ -d "$$target" ]; then find "$$target" -mindepth 1 -maxdepth 1 -exec rm -r -- {} +; fi; done

help:
	@printf '%s\n' 'Targets:' '  build    Debug binaries for all platforms' '  test     Lint, scan, unit-test, and validate binaries' '  release  Production binaries, source archive, and checksums' '  docker   Build the host-platform container image' '  clean    Remove project-scoped binary and release outputs' '  help     Show this list'
