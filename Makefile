# version: 3
# path: Makefile
# project: AyFondation/AyBomVulnScan

PYTHON      := python3
VENV        := .venv
PIP         := $(VENV)/bin/pip
PYTEST      := $(VENV)/bin/pytest
APP_DIR     := app
TEST_DIR    := tests
COMPOSE     := docker-compose

.DEFAULT_GOAL := help

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------
.PHONY: help
help:
	@echo ""
	@echo "  AyBomVulnScan — available targets"
	@echo ""
	@echo "  Setup"
	@echo "    make install        Install app + test dependencies in venv"
	@echo ""
	@echo "  Tests"
	@echo "    make test           Run all tests with coverage"
	@echo "    make test-unit      Run unit tests only"
	@echo "    make test-integ     Run integration tests only"
	@echo "    make coverage       Open HTML coverage report"
	@echo ""
	@echo "  Run (local, no Docker)"
	@echo "    make serve          Run the app with uvicorn on PORT (default 8000)"
	@echo ""
	@echo "  Docker"
	@echo "    make build          Build Docker image"
	@echo "    make up             Start the stack (detached, builds if needed)"
	@echo "    make down           Stop and remove the stack"
	@echo "    make restart        Restart the stack"
	@echo "    make logs           Follow stack logs"
	@echo "    make ps             Show stack status"
	@echo ""
	@echo "  Misc"
	@echo "    make clean          Remove venv, cache, coverage artifacts"
	@echo ""

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
.PHONY: install
install: $(VENV)/bin/activate

$(VENV)/bin/activate:
	$(PYTHON) -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -r $(APP_DIR)/requirements.txt
	$(PIP) install -r $(TEST_DIR)/requirements-test.txt
	@touch $(VENV)/bin/activate

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
.PHONY: test
test: install
	CONFIG_PATH=$(TEST_DIR)/fixtures/config_test.yml \
	PYTHONPATH=$(APP_DIR) \
	$(PYTEST) $(TEST_DIR)

.PHONY: test-unit
test-unit: install
	CONFIG_PATH=$(TEST_DIR)/fixtures/config_test.yml \
	PYTHONPATH=$(APP_DIR) \
	$(PYTEST) $(TEST_DIR)/unit -m unit -v

.PHONY: test-integ
test-integ: install
	CONFIG_PATH=$(TEST_DIR)/fixtures/config_test.yml \
	PYTHONPATH=$(APP_DIR) \
	$(PYTEST) $(TEST_DIR)/integration -m integration -v

.PHONY: coverage
coverage:
	@open coverage_html/index.html 2>/dev/null || xdg-open coverage_html/index.html 2>/dev/null || \
	echo "Open coverage_html/index.html manually"

# ---------------------------------------------------------------------------
# Run (local, no Docker) — serves API + UI with uvicorn. Uses the repo
# config.yml; requires the scanner binaries on PATH (see config.yml paths).
# ---------------------------------------------------------------------------
.PHONY: serve
serve:
	CONFIG_PATH=config.yml PYTHONPATH=$(APP_DIR) \
	$(PYTHON) -m uvicorn main:app --host 0.0.0.0 --port $${PORT:-8000}

# ---------------------------------------------------------------------------
# Docker
# ---------------------------------------------------------------------------
.PHONY: build
build:
	docker build -t ayfondation/aybomvulnscan:latest .

.PHONY: up
up:
	$(COMPOSE) up -d --build
	@echo "AyBomVulnScan up → http://localhost:$${PORT:-8000} (make logs / make down)"

.PHONY: down
down:
	$(COMPOSE) down

.PHONY: restart
restart:
	$(COMPOSE) restart

.PHONY: logs
logs:
	$(COMPOSE) logs -f

.PHONY: ps
ps:
	$(COMPOSE) ps

# ---------------------------------------------------------------------------
# Clean
# ---------------------------------------------------------------------------
.PHONY: clean
clean:
	rm -rf $(VENV)
	rm -rf coverage_html coverage.xml .coverage
	rm -rf /tmp/aybomvulnscan_test
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete