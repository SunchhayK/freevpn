# Developer shortcuts. Runtime stays stdlib-only; ruff/mypy are dev tools.
#   make help

PYTHON  ?= python3
IMAGE   ?= freevpn-gateway
COMPOSE ?= docker compose
DIST    ?= dist

VERSION  := $(shell $(PYTHON) -c "import re,pathlib;print(re.search(r'__version__ = \"([^\"]+)\"',pathlib.Path('us_proxy/__init__.py').read_text()).group(1))")
REVISION := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

.DEFAULT_GOAL := help
.PHONY: help test test-go test-swift smoke lint lint-fix typecheck check build-app \
        docker-build docker-up docker-down docker-logs wheel clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

test: ## Run the Python test suite
	$(PYTHON) -m pytest -q

test-go: ## Build and test the Apple Network Relay (relay/, needs Go 1.24+)
	cd relay && go vet ./... && go test -count=1 ./...

test-swift: ## Build and test the macOS Swift package
	cd macos && swift build && swift test

smoke: ## Start the gateway UI on a random port and probe a few endpoints
	PYTHON=$(PYTHON) scripts/smoke.sh

lint: ## Run ruff (pip install ruff)
	$(PYTHON) -m ruff check .

lint-fix: ## Apply ruff's safe autofixes
	$(PYTHON) -m ruff check --fix .

typecheck: ## Run mypy with the lenient pyproject config (pip install mypy)
	$(PYTHON) -m mypy

check: lint typecheck test ## lint + typecheck + test

build-app: ## Build macos/build/FreeVPN.app
	macos/build-app.sh

docker-build: ## Build the gateway image (no push)
	docker build --build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		-t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

docker-up: ## Start the gateway with docker compose
	$(COMPOSE) up -d --build

docker-down: ## Stop the gateway
	$(COMPOSE) down

docker-logs: ## Follow gateway logs
	$(COMPOSE) logs -f --tail=200

wheel: ## Build a wheel into dist/ (setuptools is fetched at build time only)
	$(PYTHON) -m pip wheel . --no-deps -w $(DIST)

clean: ## Remove build output and caches
	rm -rf $(DIST) build *.egg-info .pytest_cache .mypy_cache .ruff_cache macos/.build macos/build
	find . -name __pycache__ -type d -prune -not -path './.git/*' -exec rm -rf {} +
