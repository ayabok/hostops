VENV ?= .venv
PYTHON := $(VENV)/bin/python
GRANIAN := $(VENV)/bin/granian
GUNICORN := $(VENV)/bin/gunicorn

AGENT_BIN_AMD64 := dist/hostops-agent-linux-amd64
AGENT_BIN_ARM64 := dist/hostops-agent-linux-arm64
AGENT_BIN_ARM := dist/hostops-agent-linux-arm
AGENT_VERSION ?= 0.1.0

.PHONY: run run-dev build-agent build-agent-all build-agent-amd64 build-agent-arm64 build-agent-arm clean

run:
	$(GRANIAN) --interface asgi --host 127.0.0.1 --port 8094 --workers 1 --loop uvloop --http 1 --ws --workers-kill-timeout 30 --access-log server.main:app

run-dev:
	$(GUNICORN) server.main:app -k uvicorn_worker.UvicornWorker --workers 1 --bind 127.0.0.1:8094 --reload

build-agent: build-agent-all

build-agent-all: build-agent-amd64 build-agent-arm64 build-agent-arm

build-agent-amd64:
	mkdir -p dist
	cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=$(AGENT_VERSION)" -o ../$(AGENT_BIN_AMD64) ./cmd/hostops-agent
	@SHA=$$(sha256sum $(AGENT_BIN_AMD64) | awk '{print $$1}'); printf '{"version":"%s","arch":"amd64","sha256":"%s"}\n' "$(AGENT_VERSION)" "$$SHA" > $(AGENT_BIN_AMD64).meta.json
	@ls -lh $(AGENT_BIN_AMD64)

build-agent-arm64:
	mkdir -p dist
	cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.version=$(AGENT_VERSION)" -o ../$(AGENT_BIN_ARM64) ./cmd/hostops-agent
	@SHA=$$(sha256sum $(AGENT_BIN_ARM64) | awk '{print $$1}'); printf '{"version":"%s","arch":"arm64","sha256":"%s"}\n' "$(AGENT_VERSION)" "$$SHA" > $(AGENT_BIN_ARM64).meta.json
	@ls -lh $(AGENT_BIN_ARM64)

build-agent-arm:
	mkdir -p dist
	cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="-s -w -X main.version=$(AGENT_VERSION)" -o ../$(AGENT_BIN_ARM) ./cmd/hostops-agent
	@SHA=$$(sha256sum $(AGENT_BIN_ARM) | awk '{print $$1}'); printf '{"version":"%s","arch":"arm","sha256":"%s"}\n' "$(AGENT_VERSION)" "$$SHA" > $(AGENT_BIN_ARM).meta.json
	@ls -lh $(AGENT_BIN_ARM)

clean:
	rm -rf dist/ .pytest_cache/
