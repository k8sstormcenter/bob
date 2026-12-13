# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.

# Installs the agent and the storage of this project into the cluster of the current kubectl context.
#   make bob-daemon                                              the promoted chart
#   make bob-daemon BOB_CHART_VER=<version> BOB_LEARN_PERIOD=8m
#   make wait-bob-daemon
#   make alertmanager
#   make uninstall

# Chart = the promoted "latest" helm-charts release unless BOB_CHART_VER is set.
BOB_CHART_LATEST_API ?= https://api.github.com/repos/k8sstormcenter/helm-charts/releases/latest
BOB_CHART_VER ?= $(eval BOB_CHART_VER := $(shell curl -fsSL $(if $(GH_TOKEN),-H "Authorization: Bearer $(GH_TOKEN)") $(BOB_CHART_LATEST_API) | sed -n 's/.*"tag_name": *"bob-daemon-\([^"]*\)".*/\1/p'))$(if $(BOB_CHART_VER),$(BOB_CHART_VER),$(error could not resolve the promoted bob-daemon chart from $(BOB_CHART_LATEST_API); set BOB_CHART_VER))
BOB_CHART_URL ?= https://github.com/k8sstormcenter/helm-charts/releases/download/bob-daemon-$(BOB_CHART_VER)/bob-daemon-$(BOB_CHART_VER).tgz
BOB_PULL_CONFIG ?=
BOB_PULL_FLAGS := $(if $(BOB_PULL_CONFIG),--set imagePullSecrets=duckling-pull)
# The ruleset is the chart's. Tools that need it as a file generate it rather
# than reading a committed copy that can drift from what the cluster runs.
BOB_RULES ?= bob-daemon/.rules-from-chart.yaml

# The agent finds newly started containers by watching the runc binary. It knows
# /usr/bin/runc and /var/lib/rancher/k3s/data/current/bin/runc. On a node whose
# runc is elsewhere, containers started after the agent get no profile. Find the
# path on a NODE (ps -eo args | grep -oE '[^ ]*/bin/containerd-shim-runc-v2', runc
# is beside it) and pass it, with the filesystem that holds it when that is a
# separate mount:
#   make bob-daemon BOB_RUNC=/data/k3s/data/current/bin/runc BOB_RUNC_MNT=/data
BOB_RUNC ?=
BOB_RUNC_MNT ?=
ifneq ($(BOB_RUNC),)
BOB_RUNC_OK := $(shell printf '%s' "$(BOB_RUNC)" | grep -q '^/' && echo yes || echo no)
ifneq ($(BOB_RUNC_OK),yes)
$(error BOB_RUNC must be an absolute path on the cluster NODE, got "$(BOB_RUNC)")
endif
endif
export BOB_RUNC_MNT
BOB_RUNC_FLAGS := $(if $(BOB_RUNC),--set global.overrideRuntimePath=$(BOB_RUNC))

# The mount of BOB_RUNC_MNT is added by the post-renderer; BOB_POST_RENDER=1 runs it without a mount.
BOB_POST_RENDER ?=
BOB_POST_RENDERER := ./bob-daemon/post-render.sh
BOB_POST_RENDER_FLAGS := $(if $(BOB_POST_RENDER)$(BOB_RUNC_MNT),--post-renderer $(BOB_POST_RENDERER))

# Longest learning period, as a Go duration (chart default 2m).
BOB_LEARN_PERIOD ?=
ifneq ($(BOB_LEARN_PERIOD),)
BOB_LEARN_OK := $(shell printf '%s' "$(BOB_LEARN_PERIOD)" | grep -qE '^[0-9]+(s|m|h)$$' && echo yes || echo no)
ifneq ($(BOB_LEARN_OK),yes)
$(error BOB_LEARN_PERIOD must be a Go duration like 15m or 900s, got "$(BOB_LEARN_PERIOD)")
endif
endif
BOB_LEARN_FLAGS := $(if $(BOB_LEARN_PERIOD),--set nodeAgent.config.maxLearningPeriod=$(BOB_LEARN_PERIOD))

# Further helm flags, e.g. BOB_EXTRA='--set logger.level=debug'.
BOB_EXTRA ?=

# Signature verification of profiles. bobctl writes unsigned SBoBs; with verification on,
# the agent does not enforce them and keeps learning. Set by bob-daemon/set-signature-verification.sh after helm.
BOB_SIGNATURES ?= off
ifneq ($(filter-out on off,$(BOB_SIGNATURES)),)
$(error BOB_SIGNATURES must be 'on' or 'off', got "$(BOB_SIGNATURES)")
endif

.PHONY: help
help:
	@echo "make bob-daemon          install the agent and storage (BOB_CHART_VER, BOB_PULL_CONFIG, BOB_LEARN_PERIOD, BOB_RUNC, BOB_RUNC_MNT, BOB_SIGNATURES, BOB_EXTRA)"
	@echo "make wait-bob-daemon     wait until the agent's tracers run"
	@echo "make alertmanager        install the alertmanager the agent reports to"
	@echo "make show-config         print what bob-daemon would install"
	@echo "make uninstall           remove the agent, storage and alertmanager"
	@echo "make rules-from-chart    write the chart's ruleset to $(BOB_RULES)"
	@echo "make rule-coverage-gifs  render the rule-coverage cards (APP=<name> for one)"

# bob-daemon is the agent of this project, released as the chart bob-daemon.
# The agent is never restarted by a target here: it binds profiles and starts learning at pod start.
.PHONY: bob-daemon
bob-daemon:
	@echo "chart: $(BOB_CHART_URL)"
	kubectl create ns honey --dry-run=client -o yaml | kubectl apply -f -
	@if [ -n "$(BOB_PULL_CONFIG)" ]; then test -s $(BOB_PULL_CONFIG) || { echo "ERROR: no docker config at $(BOB_PULL_CONFIG)"; exit 1; }; kubectl create secret docker-registry duckling-pull -n honey --from-file=.dockerconfigjson=$(BOB_PULL_CONFIG) --dry-run=client -o yaml | kubectl apply -f -; fi
	helm upgrade --install bob-daemon $(BOB_CHART_URL) -n honey --create-namespace --values bob-daemon/values.yaml $(BOB_PULL_FLAGS) $(BOB_RUNC_FLAGS) $(BOB_LEARN_FLAGS) $(BOB_POST_RENDER_FLAGS) $(BOB_EXTRA)
	./bob-daemon/set-signature-verification.sh $(BOB_SIGNATURES)

.PHONY: show-config
show-config:
	@echo "chart:            $(BOB_CHART_URL)"
	@echo "pull config:      $(if $(BOB_PULL_CONFIG),$(BOB_PULL_CONFIG),(unset: public images, no pull secret))"
	@echo "BOB_RUNC:         $(if $(BOB_RUNC),$(BOB_RUNC),(unset: the stock runc paths))"
	@echo "BOB_RUNC_MNT:     $(if $(BOB_RUNC_MNT),$(BOB_RUNC_MNT),(unset: no extra mount))"
	@echo "BOB_LEARN_PERIOD: $(if $(BOB_LEARN_PERIOD),$(BOB_LEARN_PERIOD),(unset: chart default 2m))"
	@echo "BOB_SIGNATURES:   $(BOB_SIGNATURES)"

# Wait for bob-daemon to become Ready by itself. This is a WAIT, never a
# restart: bob-daemon binds user-supplied profiles and starts its learning
# window at pod start, so bouncing it throws that away.
.PHONY: wait-bob-daemon
wait-bob-daemon:
	@echo "Waiting for the bob-daemon DaemonSet to become ready (no restart)..."
	kubectl rollout status -n honey ds bob-daemon --timeout=300s
	@for p in $$(kubectl -n honey get pods -l app.kubernetes.io/component=bob-daemon -o name); do \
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
	@echo "=== bob-daemon pods ==="
	kubectl get pods -n honey -l app.kubernetes.io/component=bob-daemon -o wide

.PHONY: alertmanager
alertmanager:
	@echo "Deploying alertmanager in namespace honey..."
	kubectl create namespace honey --dry-run=client -o yaml | kubectl apply -f -
	kubectl apply -n honey -f bob-daemon/alertmanager.yaml
	kubectl wait --for=create pod -l app=alertmanager -n honey --timeout=60s
	kubectl wait --for=condition=ready pod -l app=alertmanager -n honey --timeout=120s
	@echo "Alertmanager ready. Forward with: kubectl -n honey port-forward svc/alertmanager 9093:9093"

.PHONY: uninstall
uninstall:
	-helm uninstall -n honey bob-daemon
	-kubectl delete -n honey -f bob-daemon/alertmanager.yaml --ignore-not-found

.PHONY: rules-from-chart
rules-from-chart: $(BOB_RULES)

$(BOB_RULES):
	@helm template bob-daemon $(BOB_CHART_URL) --set alertCRD.installDefault=true 2>/dev/null \
	  | python3 -c "import sys,yaml;[yaml.safe_dump(d,sys.stdout) for d in yaml.safe_load_all(sys.stdin) if d and d.get('kind')=='Rules']" > $@
	@test -s $@ || { rm -f $@; echo 'ERROR: no Rules object in $(BOB_CHART_VER)'; exit 1; }
	@echo "wrote $@ from $(BOB_CHART_VER)"

# One rule-coverage card per contrast SBoB, defined in bob-daemon/rule-coverage.yaml.
# Every rule in the ruleset is accounted for as verified / probe / excluded / gap,
# so a rule that cannot fire on an app is never confused with one nobody covered.
#   make rule-coverage-gifs              # all apps
#   make rule-coverage-gifs APP=redis    # one app
.PHONY: rule-coverage-gifs
rule-coverage-gifs: rules-from-chart
	python3 scripts/render-rule-coverage-gif.py \
	  --config bob-daemon/rule-coverage.yaml \
	  --ruleset $(BOB_RULES) \
	  $(if $(APP),$(foreach a,$(APP),--app $(a)),)
