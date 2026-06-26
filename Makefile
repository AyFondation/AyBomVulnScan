# version: 5
# path: Makefile
# project: AyFondation/AyBomVulnScan

PYTHON      := python3
VENV        := .venv
PIP         := $(VENV)/bin/pip
PYTEST      := $(VENV)/bin/pytest
APP_DIR     := app
TEST_DIR    := tests
COMPOSE     := docker-compose
KUBECTL     ?= kubectl
K8S_NS      := aybomvulnscan
LOCAL_HOST  ?= app.kube.local
TLS_HOST    ?= aybomvulnscan.local
INGRESS_NGINX_VERSION ?= controller-v1.11.3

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
	@echo "  Kubernetes (local cluster)"
	@echo "    make k8s-up         Deploy 'local' overlay (HTTP ingress + PVC cache)"
	@echo "    make k8s-dev        Deploy 'dev' overlay (HTTPS ingress + TLS secret)"
	@echo "    make k8s-ingress-nginx  Install the ingress-nginx controller"
	@echo "    make k8s-tls        (Re)create the self-signed TLS secret for dev"
	@echo "    make k8s-pf         Port-forward Service to localhost:8000"
	@echo "    make k8s-ingress-pf Port-forward the ingress controller to :8080"
	@echo "    make k8s-status     Show pods / svc / deploy / pvc / ingress"
	@echo "    make k8s-logs       Follow app logs"
	@echo "    make k8s-down       Delete the deployment (namespace + PV)"
	@echo "    make k8s-tools      Install kubectl into ~/.local/bin"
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
# Kubernetes (local cluster: Docker Desktop / kind). Wrappers around kubectl —
# the image must exist in the cluster runtime (build + imagePullPolicy
# IfNotPresent). Override the binary with `make k8s-up KUBECTL=/path/to/kubectl`.
# ---------------------------------------------------------------------------
.PHONY: k8s-up
k8s-up: build
	$(KUBECTL) apply -k k8s/overlays/local
	$(KUBECTL) -n $(K8S_NS) rollout status deploy/aybomvulnscan --timeout=5m
	@echo "Deployed (local). Ingress (needs ingress-nginx): http://$(LOCAL_HOST)"
	@echo "Or without a controller:  make k8s-pf  ->  http://localhost:8000"

.PHONY: k8s-dev
k8s-dev: build
	$(KUBECTL) apply -k k8s/overlays/dev
	$(MAKE) --no-print-directory k8s-tls
	$(KUBECTL) -n $(K8S_NS) rollout status deploy/aybomvulnscan --timeout=5m
	@echo "Deployed (dev). Map $(TLS_HOST) -> 127.0.0.1 in /etc/hosts: https://$(TLS_HOST)"

.PHONY: k8s-ingress-nginx
k8s-ingress-nginx:
	$(KUBECTL) apply -f https://raw.githubusercontent.com/kubernetes/ingress-nginx/$(INGRESS_NGINX_VERSION)/deploy/static/provider/cloud/deploy.yaml
	$(KUBECTL) -n ingress-nginx rollout status deploy/ingress-nginx-controller --timeout=5m
	@echo "ingress-nginx ready (Service type LoadBalancer -> localhost on Docker Desktop)"

.PHONY: k8s-tls
k8s-tls:
	@tmp=$$(mktemp -d); \
	openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
	  -keyout $$tmp/tls.key -out $$tmp/tls.crt \
	  -subj "/CN=$(TLS_HOST)" -addext "subjectAltName=DNS:$(TLS_HOST)" >/dev/null 2>&1; \
	$(KUBECTL) -n $(K8S_NS) create secret tls aybomvulnscan-tls \
	  --cert=$$tmp/tls.crt --key=$$tmp/tls.key --dry-run=client -o yaml \
	  | $(KUBECTL) apply -f - ; \
	rm -rf $$tmp; \
	echo "TLS secret 'aybomvulnscan-tls' ready (self-signed, CN=$(TLS_HOST))"

.PHONY: k8s-down
k8s-down:
	$(KUBECTL) delete namespace $(K8S_NS) --ignore-not-found
	$(KUBECTL) delete pv aybomvulnscan-cache --ignore-not-found

.PHONY: k8s-status
k8s-status:
	$(KUBECTL) -n $(K8S_NS) get pods,svc,deploy,pvc,ingress

.PHONY: k8s-logs
k8s-logs:
	$(KUBECTL) -n $(K8S_NS) logs -f deploy/aybomvulnscan

.PHONY: k8s-pf
k8s-pf:
	$(KUBECTL) -n $(K8S_NS) port-forward svc/aybomvulnscan 8000:8000

.PHONY: k8s-ingress-pf
k8s-ingress-pf:
	@echo "Ingress on http://$(LOCAL_HOST):8080  (Host header routes to the app)"
	$(KUBECTL) -n ingress-nginx port-forward svc/ingress-nginx-controller 8080:80

.PHONY: k8s-tools
k8s-tools:
	@mkdir -p $(HOME)/.local/bin
	@v=$$(curl -sSL https://dl.k8s.io/release/stable.txt); \
	  curl -sSL "https://dl.k8s.io/release/$$v/bin/linux/amd64/kubectl" -o $(HOME)/.local/bin/kubectl && \
	  chmod +x $(HOME)/.local/bin/kubectl && echo "kubectl $$v -> $(HOME)/.local/bin/kubectl"
	@echo "Add to PATH if needed: export PATH=$(HOME)/.local/bin:\$$PATH"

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