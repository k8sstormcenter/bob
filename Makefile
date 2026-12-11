# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.

# Installs the agent and the storage of this project into the cluster of the current kubectl context.
#   make bob-daemon                                              the promoted chart
#   make bob-daemon KUBESCAPE_CHART_VER=<version> KS_LEARN_PERIOD=8m
#   make wait-node-agent
#   make alertmanager
#   make uninstall

# Chart = the promoted "latest" helm-charts release unless KUBESCAPE_CHART_VER is set.
KUBESCAPE_CHART_LATEST_API ?= https://api.github.com/repos/k8sstormcenter/helm-charts/releases/latest
KUBESCAPE_CHART_VER ?= $(eval KUBESCAPE_CHART_VER := $(shell curl -fsSL $(if $(GH_TOKEN),-H "Authorization: Bearer $(GH_TOKEN)") $(KUBESCAPE_CHART_LATEST_API) | sed -n 's/.*"tag_name": *"\(kubescape-operator\|bob-daemon\)-\([^"]*\)".*/\2/p'))$(if $(KUBESCAPE_CHART_VER),$(KUBESCAPE_CHART_VER),$(error could not resolve the promoted kubescape chart from $(KUBESCAPE_CHART_LATEST_API); set KUBESCAPE_CHART_VER))
KUBESCAPE_CHART_NAME ?= $(eval KUBESCAPE_CHART_NAME := $(shell for n in bob-daemon kubescape-operator; do curl -fsLI -o /dev/null "https://github.com/k8sstormcenter/helm-charts/releases/download/$$n-$(KUBESCAPE_CHART_VER)/$$n-$(KUBESCAPE_CHART_VER).tgz" && { echo $$n; break; }; done))$(if $(KUBESCAPE_CHART_NAME),$(KUBESCAPE_CHART_NAME),$(error no chart release $(KUBESCAPE_CHART_VER) under bob-daemon or kubescape-operator))
KUBESCAPE_CHART_URL ?= https://github.com/k8sstormcenter/helm-charts/releases/download/$(KUBESCAPE_CHART_NAME)-$(KUBESCAPE_CHART_VER)/$(KUBESCAPE_CHART_NAME)-$(KUBESCAPE_CHART_VER).tgz
# The agent and storage images under their public names: the same digests the chart pins, no pull secret needed.
BOB_DAEMON_IMAGE ?= docker.io/billofbehavior/bob-daemon
BOB_KEEPER_IMAGE ?= docker.io/billofbehavior/bob-keeper
KS_IMAGE_FLAGS := --set nodeAgent.image.repository=$(BOB_DAEMON_IMAGE) --set storage.image.repository=$(BOB_KEEPER_IMAGE)
# The ruleset is the chart's. Tools that need it as a file generate it rather
# than reading a committed copy that can drift from what the cluster runs.
KUBESCAPE_RULES ?= kubescape/.rules-from-chart.yaml

# The agent finds newly started containers by watching the runc binary. It knows
# /usr/bin/runc and /var/lib/rancher/k3s/data/current/bin/runc. On a node whose
# runc is elsewhere, containers started after the agent get no profile. Find the
# path on a NODE (ps -eo args | grep -oE '[^ ]*/bin/containerd-shim-runc-v2', runc
# is beside it) and pass it, with the filesystem that holds it when that is a
# separate mount:
#   make bob-daemon KS_RUNC=/data/k3s/data/current/bin/runc KS_RUNC_MNT=/data
KS_RUNC ?=
KS_RUNC_MNT ?=
ifneq ($(KS_RUNC),)
KS_RUNC_OK := $(shell printf '%s' "$(KS_RUNC)" | grep -q '^/' && echo yes || echo no)
ifneq ($(KS_RUNC_OK),yes)
$(error KS_RUNC must be an absolute path on the cluster NODE, got "$(KS_RUNC)")
endif
endif
export KS_RUNC_MNT
KS_RUNC_FLAGS := $(if $(KS_RUNC),--set global.overrideRuntimePath=$(KS_RUNC))

# The mount of KS_RUNC_MNT is added by the post-renderer; KS_POST_RENDER=1 runs it without a mount.
KS_POST_RENDER ?=
KS_POST_RENDERER := ./kubescape/post-render.sh
KS_POST_RENDER_FLAGS := $(if $(KS_POST_RENDER)$(KS_RUNC_MNT),--post-renderer $(KS_POST_RENDERER))

# Longest learning period, as a Go duration (chart default 2m).
KS_LEARN_PERIOD ?=
ifneq ($(KS_LEARN_PERIOD),)
KS_LEARN_OK := $(shell printf '%s' "$(KS_LEARN_PERIOD)" | grep -qE '^[0-9]+(s|m|h)$$' && echo yes || echo no)
ifneq ($(KS_LEARN_OK),yes)
$(error KS_LEARN_PERIOD must be a Go duration like 15m or 900s, got "$(KS_LEARN_PERIOD)")
endif
endif
KS_LEARN_FLAGS := $(if $(KS_LEARN_PERIOD),--set nodeAgent.config.maxLearningPeriod=$(KS_LEARN_PERIOD))

# Further helm flags, e.g. KS_EXTRA='--set logger.level=debug'.
KS_EXTRA ?=

# Signature verification of profiles. bobctl writes unsigned SBoBs; with verification on,
# the agent does not enforce them and keeps learning. Set by kubescape/set-signature-verification.sh after helm.
KS_SIGNATURES ?= off
ifneq ($(filter-out on off,$(KS_SIGNATURES)),)
$(error KS_SIGNATURES must be 'on' or 'off', got "$(KS_SIGNATURES)")
endif

.PHONY: help
help:
	@echo "make bob-daemon          install the agent and storage (KUBESCAPE_CHART_VER, KS_LEARN_PERIOD, KS_RUNC, KS_RUNC_MNT, KS_SIGNATURES, KS_EXTRA)"
	@echo "make wait-node-agent     wait until the agent's tracers run"
	@echo "make alertmanager        install the alertmanager the agent reports to"
	@echo "make show-config         print what bob-daemon would install"
	@echo "make uninstall           remove the agent, storage and alertmanager"
	@echo "make rules-from-chart    write the chart's ruleset to $(KUBESCAPE_RULES)"
	@echo "make rule-coverage-gifs  render the rule-coverage cards (APP=<name> for one)"

# bob-daemon is the agent of this project. Its chart is released as bob-daemon; older versions as kubescape-operator.
# The agent is never restarted by a target here: it binds profiles and starts learning at pod start.
.PHONY: bob-daemon
bob-daemon:
	@echo "chart: $(KUBESCAPE_CHART_URL)"
	@echo "images: $(BOB_DAEMON_IMAGE) (agent), $(BOB_KEEPER_IMAGE) (storage)"
	kubectl create ns honey --dry-run=client -o yaml | kubectl apply -f -
	helm upgrade --install kubescape $(KUBESCAPE_CHART_URL) -n honey --create-namespace --values kubescape/values.yaml $(KS_IMAGE_FLAGS) $(KS_RUNC_FLAGS) $(KS_LEARN_FLAGS) $(KS_POST_RENDER_FLAGS) $(KS_EXTRA)
	./kubescape/set-signature-verification.sh $(KS_SIGNATURES)

# The earlier name of bob-daemon, kept for existing callers.
.PHONY: kubescape
kubescape: bob-daemon

.PHONY: show-config
show-config:
	@echo "chart:            $(KUBESCAPE_CHART_URL)"
	@echo "images:           $(BOB_DAEMON_IMAGE), $(BOB_KEEPER_IMAGE)"
	@echo "KS_RUNC:          $(if $(KS_RUNC),$(KS_RUNC),(unset: the stock runc paths))"
	@echo "KS_RUNC_MNT:      $(if $(KS_RUNC_MNT),$(KS_RUNC_MNT),(unset: no extra mount))"
	@echo "KS_LEARN_PERIOD:  $(if $(KS_LEARN_PERIOD),$(KS_LEARN_PERIOD),(unset: chart default 2m))"
	@echo "KS_SIGNATURES:    $(KS_SIGNATURES)"

# Wait for node-agent to become Ready by itself. This is a WAIT, never a
# restart: node-agent binds user-supplied profiles and starts its learning
# window at pod start, so bouncing it throws that away.
.PHONY: wait-node-agent
wait-node-agent:
	@echo "Waiting for node-agent DaemonSet to become ready (no restart)..."
	kubectl rollout status -n honey ds node-agent --timeout=300s
	@for p in $$(kubectl -n honey get pods -l app.kubernetes.io/component=node-agent -o name); do \
	  for i in $$(seq 1 90); do \
	    L=$$(kubectl -n honey logs $$p 2>/dev/null | grep 'Started tracer'); \
	    echo "$$L" | grep -q trace_open && echo "$$L" | grep -q trace_exec && break; \
	    sleep 5; \
	  done; \
	  prev=-1; for i in $$(seq 1 30); do \
	    n=$$(kubectl -n honey logs $$p 2>/dev/null | grep -c 'Started tracer'); \
	    [ "$$n" = "$$prev" ] && break; prev=$$n; sleep 10; \
	  done; \
	  echo "$$p: $$prev tracers started"; \
	done
	@echo "=== node-agent pods ==="
	kubectl get pods -n honey -l app.kubernetes.io/component=node-agent -o wide

.PHONY: alertmanager
alertmanager:
	@echo "Deploying alertmanager in honey namespace..."
	kubectl create namespace honey --dry-run=client -o yaml | kubectl apply -f -
	kubectl apply -n honey -f kubescape/alertmanager.yaml
	kubectl wait --for=create pod -l app=alertmanager -n honey --timeout=60s
	kubectl wait --for=condition=ready pod -l app=alertmanager -n honey --timeout=120s
	@echo "Alertmanager ready. Forward with: kubectl -n honey port-forward svc/alertmanager 9093:9093"

.PHONY: uninstall
uninstall:
	-helm uninstall -n honey kubescape
	-kubectl delete -n honey -f kubescape/alertmanager.yaml --ignore-not-found

.PHONY: rules-from-chart
rules-from-chart: $(KUBESCAPE_RULES)

$(KUBESCAPE_RULES):
	@helm template kubescape $(KUBESCAPE_CHART_URL) --set alertCRD.installDefault=true 2>/dev/null \
	  | python3 -c "import sys,yaml;[yaml.safe_dump(d,sys.stdout) for d in yaml.safe_load_all(sys.stdin) if d and d.get('kind')=='Rules']" > $@
	@test -s $@ || { rm -f $@; echo 'ERROR: no Rules object in $(KUBESCAPE_CHART_VER)'; exit 1; }
	@echo "wrote $@ from $(KUBESCAPE_CHART_VER)"

# One rule-coverage card per contrast SBoB, defined in kubescape/rule-coverage.yaml.
# Every rule in the ruleset is accounted for as verified / probe / excluded / gap,
# so a rule that cannot fire on an app is never confused with one nobody covered.
#   make rule-coverage-gifs              # all apps
#   make rule-coverage-gifs APP=redis    # one app
.PHONY: rule-coverage-gifs
rule-coverage-gifs: rules-from-chart
	python3 scripts/render-rule-coverage-gif.py \
	  --config kubescape/rule-coverage.yaml \
	  --ruleset $(KUBESCAPE_RULES) \
	  $(if $(APP),$(foreach a,$(APP),--app $(a)),)
