# On macOS, the targets that need Linux run in the virtual machine of hack/lima.yaml.
LINUX := hack/linux.sh
BUF ?= go run github.com/bufbuild/buf/cmd/buf@v1.68.4
HELM ?= helm
REGISTRY ?= ghcr.io/isochore/rhodamine
VERSION ?= devel
# The CNI of the kind cluster. hack/kind.sh has the names.
CNI ?= default
ifneq ($(filter cilium antrea ovn-kubernetes,$(CNI)),)
HELM_ARGS ?= --set agent.geneve=true
endif
GENERATED := api deploy/helm/rhodamine/crds docs/reference pkg/datapath

.PHONY: help
help: ## Show the targets
	@awk -F ':.*## ' '/^[a-z0-9-]+:.*## / {printf "%-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: build
build: ## Build the programs for this platform into bin and target
	go build -ldflags '-X main.version=$(VERSION)' -o bin/ ./cmd/...
	cargo build

.PHONY: generate
generate: ## Generate the API, the messages, the eBPF programs, and the references
	go generate ./api/...
	$(BUF) generate
	$(LINUX) go generate ./pkg/datapath

.PHONY: versions
versions: ## Fail if the parts have different versions
	hack/versions.sh

.PHONY: verify
verify: versions generate ## Fail for an old generated file or go.mod, or an incompatible message
	go mod tidy -diff
	cd sdk/go && go mod tidy -diff
	@if tag=$$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null); then \
	echo "comparing the messages with $$tag"; $(BUF) breaking --against ".git#tag=$$tag"; \
	else echo "there is no release to compare the messages with"; fi
	@changes=$$(git status --porcelain -- $(GENERATED)); \
	[ -z "$$changes" ] || { echo "commit these files:"; echo "$$changes"; exit 1; }

.PHONY: lint
lint: ## Run the linters
	GOOS=linux golangci-lint run
	cd sdk/go && golangci-lint run
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	$(BUF) lint
	$(HELM) lint --strict deploy/helm/rhodamine

.PHONY: lint-workflows
lint-workflows: ## Look for security faults in the workflows of GitHub
	uvx zizmor@1.30.1 --persona=auditor .github

.PHONY: vulnerabilities
vulnerabilities: ## Look for known vulnerabilities in the dependencies
	GOTOOLCHAIN=auto go run github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.8.1 scan source --recursive .

.PHONY: test
test: ## Run the tests that need no privileges
	go test -race ./...
	cd sdk/go && go test -race ./...
	cargo test

.PHONY: test-python
test-python: ## Run the tests and the linters of the Python SDK
	cd sdk/python && uv venv --quiet --allow-existing && \
	uv pip install --quiet -e '.[httpx,requests]' --group dev && \
	.venv/bin/pytest && .venv/bin/mypy && .venv/bin/ruff check . && .venv/bin/ruff format --check .

.PHONY: test-root
test-root: ## Run the tests of the eBPF programs, the agent, and the proxy with sudo
	$(LINUX) hack/test-root.sh

.PHONY: test-kernels
test-kernels: ## Run the tests of the eBPF programs on each supported kernel
	$(LINUX) test/vmtest/run.sh

.PHONY: test-envoy
test-envoy: ## Run the enforcer and the filter in Envoy
	$(LINUX) test/envoy/run.sh

.PHONY: images
images: ## Build the images for the architecture of this machine
	$(LINUX) env REGISTRY=$(REGISTRY) VERSION=$(VERSION) docker buildx bake --load

.PHONY: kind-up
kind-up: ## Start a kind cluster, for example with CNI=cilium or RUNTIME_CLASS=gvisor
	$(LINUX) env RUNTIME_CLASS=$(RUNTIME_CLASS) hack/kind.sh up $(CNI)

.PHONY: kind-load
kind-load: ## Build the images and copy them to the kind cluster
	$(LINUX) env REGISTRY=$(REGISTRY) VERSION=$(VERSION) docker buildx bake --load default e2e
	$(LINUX) hack/kind.sh load $(foreach c,controller agent wire enforcer e2e,$(REGISTRY)/$(c):$(VERSION))

.PHONY: kind-down
kind-down: ## Delete the kind cluster
	$(LINUX) hack/kind.sh down

.PHONY: e2e
e2e: ## Run the end-to-end tests in the kind cluster
	KUBECONFIG=$(CURDIR)/_output/kubeconfig REGISTRY=$(REGISTRY) VERSION=$(VERSION) HELM_ARGS='$(HELM_ARGS)' \
	go test -v -count=1 -tags e2e -timeout 30m ./test/e2e

website/node_modules: website/package.json website/package-lock.json
	npm --prefix website ci --ignore-scripts
	touch $@

website website-dev: export ASTRO_TELEMETRY_DISABLED := 1

.PHONY: website
website: website/node_modules ## Build the website from docs, and fail for a broken link
	npm --prefix website test
	npm --prefix website run build

.PHONY: website-dev
website-dev: website/node_modules ## Serve the website, and update it after each change in docs
	npm --prefix website run dev

.PHONY: clean
clean: ## Delete the build output
	rm -rf bin _output sdk/python/.venv website/.astro website/dist website/node_modules website/src/content
	cargo clean
