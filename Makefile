# Targets: build, test, lint, licenses, verify, e2e-up, e2e, e2e-down  (see docs/prompts/00-master-build-prompt.md)
MODULES := issuer agent test/e2e
export PATH := $(PATH):$(shell go env GOPATH)/bin

.PHONY: build test lint licenses verify e2e-up e2e e2e-down nginx-test test-integration

build:
	cd issuer && go build -trimpath -o ../bin/piko-issuer ./cmd/piko-issuer
	cd agent  && go build -trimpath -o ../bin/piko-tunnel ./cmd/piko-tunnel

test:
	@for m in $(MODULES); do (cd $$m && go test -race -count=1 ./...) || exit 1; done

lint:
	@test -z "$$(gofmt -l $(MODULES))" || { gofmt -l $(MODULES); exit 1; }
	@for m in $(MODULES); do (cd $$m && go vet ./... && { command -v staticcheck >/dev/null && staticcheck ./... || echo "SKIPPED staticcheck (not installed)"; }) || exit 1; done

licenses:
	python3 scripts/licenses.py

verify:
	sh scripts/ci.sh

nginx-test:
	cd config/nginx/test && sh run.sh

e2e-up:
	deploy/compose/scripts/up.sh

# Session 0: the smoke checks. Later sessions add the Go scenarios under test/e2e.
e2e: agent-image
	deploy/compose/scripts/check.sh

# Removes containers, networks, volumes and the generated certificates (passwords and the Piko source copy are kept).
e2e-down:
	deploy/compose/scripts/down.sh

# Issuer integration tests against the compose postgres and openbao (starts only those services, published on 127.0.0.1).
test-integration:
	deploy/compose/scripts/itest-up.sh
	. deploy/compose/.generated/itest.env && cd issuer && go test -race -count=1 ./...

# Session 6 (agent track): build the agent image and run the static-key smoke test of the "agents" profile.
.PHONY: agent-image agent-smoke
agent-image:
	deploy/compose/scripts/prepare-agent.sh
	docker build -t piko-compose/agent:dev deploy/compose/.generated/agent-src

agent-smoke:
	deploy/compose/scripts/agent-smoke.sh
