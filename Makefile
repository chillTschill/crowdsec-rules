include versions.env

SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c

HELM_DOCS := bin/helm-docs
HELM_DOCS_NUM := $(patsubst v%,%,$(HELM_DOCS_VERSION))

.PHONY: crowdsec-chart
crowdsec-chart: ## Regenerate chart files, groups.yaml, skip.txt, and e2e probes from HUB_SHA.
	./hack/generate.sh

.PHONY: check
check: crowdsec-chart ## Fail if crowdsec-chart would change the tree.
	@dirty="$$(git status --porcelain -- charts/kubewaf-crowdsec test/e2e/probes.tsv test/e2e/policies)"; \
	if [ -n "$$dirty" ]; then \
	  printf '%s\n' "$$dirty"; \
	  git diff -- charts/kubewaf-crowdsec test/e2e/probes.tsv test/e2e/policies; \
	  exit 1; \
	fi

.PHONY: helm-docs
helm-docs: $(HELM_DOCS) ## Render charts/kubewaf-crowdsec/README.md.
	$(HELM_DOCS) --chart-search-root ./charts

.PHONY: helm-lint
helm-lint: ## helm lint the chart and check curated RuleSets.
	helm lint charts/kubewaf-crowdsec
	python3 hack/check-rulesets.py

.PHONY: e2e
e2e: ## Kind e2e. Installs kubeWAF per KUBEWAF_SOURCE, then probes the chart.
	bash test/e2e/run.sh

$(HELM_DOCS):
	mkdir -p bin
	arch="$$(uname -m)"; \
	case "$$arch" in \
	  x86_64) cpu=x86_64 ;; \
	  aarch64|arm64) cpu=arm64 ;; \
	  *) echo "unsupported arch $$arch" >&2; exit 1 ;; \
	esac; \
	curl -fsSL -o bin/helm-docs.tgz \
	  "https://github.com/norwoodj/helm-docs/releases/download/$(HELM_DOCS_VERSION)/helm-docs_$(HELM_DOCS_NUM)_Linux_$${cpu}.tar.gz"
	tar -C bin -xzf bin/helm-docs.tgz helm-docs
	rm -f bin/helm-docs.tgz
	chmod +x $(HELM_DOCS)
