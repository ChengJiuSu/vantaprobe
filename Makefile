BINARY       := vantaprobe
BIN_DIR      := bin
DIST_DIR     := dist
CMD_PKG      := ./cmd/vantaprobe
GO           ?= go
CGO_ENABLED  := 0
BUILD_FLAGS  := -trimpath -ldflags="-s -w"

SERVER_ADDR  ?= :8080
SERVER_URL   ?= http://127.0.0.1:8080
AGENT_TOKEN  ?= dev-agent
ADMIN_TOKEN  ?= dev-admin
AGENT_ID     ?= pop-ru-mow-1
AGENT_TAGS     ?= region=RU,country=RU,asn=12389,isp=Rostelecom
DOCKER_COMPOSE   ?= docker compose
COMPOSE_ENV_FILE := $(if $(wildcard deployments/.env),--env-file deployments/.env,)
GO_IMAGE         ?= golang:1.26-alpine
ALPINE_IMAGE   ?= alpine:3.21
GOPROXY        ?= https://proxy.golang.org,direct

.DEFAULT_GOAL := help

.PHONY: help build build-all test test-race test-cover vet check-boundaries ci \
        run-server run-agent dev-cluster \
        docker-server-up docker-server-down docker-agent-up docker-agent-down \
        docker-up docker-down clean

help: ## Show available make targets
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} \
		/^[a-zA-Z0-9_-]+:.*##/ { printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@echo ""

build: ## Build zero-CGO binary for current OS/Arch -> bin/vantaprobe
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build $(BUILD_FLAGS) -o $(BIN_DIR)/$(BINARY) $(CMD_PKG)
	@echo "Built $(BIN_DIR)/$(BINARY)"

build-all: ## Cross-compile zero-CGO binaries (linux/windows/darwin) -> dist/
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 $(GO) build $(BUILD_FLAGS) -o $(DIST_DIR)/$(BINARY)-linux-amd64 $(CMD_PKG)
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 $(GO) build $(BUILD_FLAGS) -o $(DIST_DIR)/$(BINARY)-linux-arm64 $(CMD_PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build $(BUILD_FLAGS) -o $(DIST_DIR)/$(BINARY)-windows-amd64.exe $(CMD_PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 $(GO) build $(BUILD_FLAGS) -o $(DIST_DIR)/$(BINARY)-darwin-arm64 $(CMD_PKG)
	@ls -lh $(DIST_DIR)/

test: ## Run all unit and integration tests (zero external network)
	$(GO) test ./...

test-race: ## Run full test suite with Go race detector (-race)
	$(GO) test -race -v ./...

test-cover: ## Run tests and print coverage summary -> coverage.out
	$(GO) test -race -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -n 1

vet: ## Run go vet across all packages
	$(GO) vet ./...

check-boundaries: ## Enforce strict package boundary (pkg/ must not import internal/)
	@if $(GO) list -f '{{.ImportPath}} -> {{.Imports}}' ./pkg/... | grep -E 'vantaprobe/internal/'; then \
		echo "ERROR: pkg/ packages must not import internal/"; \
		exit 1; \
	fi
	@echo "Package boundary check passed."

ci: check-boundaries vet test-race build ## Run full local CI checks (boundaries + vet + race tests + build)

run-server: build ## Build and start local control plane + Web Console (http://127.0.0.1:8080)
	./$(BIN_DIR)/$(BINARY) server \
		--listen $(SERVER_ADDR) \
		--agent-token $(AGENT_TOKEN) \
		--admin-token $(ADMIN_TOKEN)

run-agent: build ## Build and start a sample PoP agent connecting to SERVER_URL
	./$(BIN_DIR)/$(BINARY) agent \
		--server $(SERVER_URL) \
		--token $(AGENT_TOKEN) \
		--id $(AGENT_ID) \
		--tags "$(AGENT_TAGS)"

dev-cluster: build ## Run Server + 3 regional PoP Agents (RU/SEA/EU) locally without Docker (Ctrl+C to stop)
	@echo "Starting local VantaProbe cluster on $(SERVER_URL) (Admin Token: $(ADMIN_TOKEN))"
	@bash -c '\
		set -e; \
		PIDS=(); \
		cleanup() { echo ""; echo "Stopping local VantaProbe cluster..."; for p in "$${PIDS[@]}"; do kill "$$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }; \
		trap cleanup INT TERM EXIT; \
		./$(BIN_DIR)/$(BINARY) server --listen $(SERVER_ADDR) --agent-token $(AGENT_TOKEN) --admin-token $(ADMIN_TOKEN) & PIDS+=($$!); \
		sleep 1; \
		./$(BIN_DIR)/$(BINARY) agent --server $(SERVER_URL) --token $(AGENT_TOKEN) --id pop-ru-mow-1 --tags "region=RU,country=RU,asn=12389,isp=Rostelecom" & PIDS+=($$!); \
		./$(BIN_DIR)/$(BINARY) agent --server $(SERVER_URL) --token $(AGENT_TOKEN) --id pop-sea-sg-1 --tags "region=SEA,country=SG,asn=7473,isp=Singtel" & PIDS+=($$!); \
		./$(BIN_DIR)/$(BINARY) agent --server $(SERVER_URL) --token $(AGENT_TOKEN) --id pop-eu-fra-1 --tags "region=EU,country=DE,asn=3320,isp=DTAG" & PIDS+=($$!); \
		echo "Cluster ready! Open $(SERVER_URL) (Admin Token: $(ADMIN_TOKEN)). Press Ctrl+C to stop."; \
		wait'

docker-server-up: ## Build and start ONLY the Control Plane Server via Docker Compose (production)
	$(DOCKER_COMPOSE) $(COMPOSE_ENV_FILE) -f deployments/docker-compose.server.yml build \
		--build-arg GO_IMAGE=$(GO_IMAGE) \
		--build-arg ALPINE_IMAGE=$(ALPINE_IMAGE) \
		--build-arg GOPROXY=$(GOPROXY)
	$(DOCKER_COMPOSE) $(COMPOSE_ENV_FILE) -f deployments/docker-compose.server.yml up -d

docker-server-down: ## Stop the Docker Compose Control Plane Server
	$(DOCKER_COMPOSE) $(COMPOSE_ENV_FILE) -f deployments/docker-compose.server.yml down

docker-agent-up: ## Build and start ONLY a Regional PoP Agent via Docker Compose (configure deployments/.env)
	$(DOCKER_COMPOSE) $(COMPOSE_ENV_FILE) -f deployments/docker-compose.agent.yml build \
		--build-arg GO_IMAGE=$(GO_IMAGE) \
		--build-arg ALPINE_IMAGE=$(ALPINE_IMAGE) \
		--build-arg GOPROXY=$(GOPROXY)
	$(DOCKER_COMPOSE) $(COMPOSE_ENV_FILE) -f deployments/docker-compose.agent.yml up -d

docker-agent-down: ## Stop the Docker Compose PoP Agent
	$(DOCKER_COMPOSE) $(COMPOSE_ENV_FILE) -f deployments/docker-compose.agent.yml down

docker-up: ## Local demo: build once and launch Server + 3 simulated Agents on one host
	$(DOCKER_COMPOSE) -f deployments/docker-compose.yml build \
		--build-arg GO_IMAGE=$(GO_IMAGE) \
		--build-arg ALPINE_IMAGE=$(ALPINE_IMAGE) \
		--build-arg GOPROXY=$(GOPROXY) \
		vantaprobe-server
	$(DOCKER_COMPOSE) -f deployments/docker-compose.yml up

docker-down: ## Stop and remove local demo Docker Compose stack
	$(DOCKER_COMPOSE) -f deployments/docker-compose.yml down

build-android-aar: ## Build Android AAR library from pkg/mobile (requires gomobile + Android NDK)
	mkdir -p $(DIST_DIR)/mobile
	gomobile bind -target=android -androidapi 23 -ldflags="-s -w" -o $(DIST_DIR)/mobile/vantaprobe.aar ./pkg/mobile

build-ios-xcframework: ## Build iOS XCFramework from pkg/mobile (requires macOS + Xcode + gomobile)
	mkdir -p $(DIST_DIR)/mobile
	gomobile bind -target=ios -iosversion=13.0 -ldflags="-s -w" -o $(DIST_DIR)/mobile/VantaProbe.xcframework ./pkg/mobile

clean: ## Remove build artifacts and coverage files
	rm -rf $(BIN_DIR) $(DIST_DIR) coverage.out
