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
	@# Files behind build tags are not seen by the lines above: test/e2e (tag e2e, the scenarios) and agent (tag stress).
	@(cd test/e2e && go vet -tags e2e ./... && { command -v staticcheck >/dev/null && staticcheck -tags e2e ./... || echo "SKIPPED staticcheck e2e (not installed)"; }) || exit 1
	@(cd agent && go vet -tags stress ./... && { command -v staticcheck >/dev/null && staticcheck -tags stress ./... || echo "SKIPPED staticcheck stress (not installed)"; }) || exit 1

licenses:
	python3 scripts/licenses.py

verify:
	sh scripts/ci.sh

nginx-test:
	cd config/nginx/test && sh run.sh

e2e-up:
	deploy/compose/scripts/up.sh

# The shell smoke checks, then the Go scenarios E-01 to E-23 (build tag e2e, so "make test" never starts containers).
# The results table is printed and written to test/e2e/.results/e2e-results.md. Needs: make e2e-up.
e2e: agent-image
	deploy/compose/scripts/check.sh
	cd test/e2e && go test -tags e2e -count=1 -v -timeout 40m ./scenarios/...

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
