# Short commands that call the Python code. Run `make help` for the list.
PY      := .venv/bin/python
STUDY   ?=
SENDER  ?=
ROUNDS  ?=
POLICY  ?= default
RUNS    ?= runs
RUN     ?=
INPUT   ?=

.DEFAULT_GOAL := help
.PHONY: help doctor reproduce figures tables cubic-check download extract demo run analyze test test-live clean

help:  ## Show this list
	@grep -hE '^[a-z%-]+:.*##' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | expand -t 16

.venv/.ready: pyproject.toml
	python3 -m venv .venv
	$(PY) -m pip install --quiet --upgrade pip
	$(PY) -m pip install --quiet 'matplotlib>=3.8,<4' 'PyYAML>=6,<7'
	@touch $@

# Paper results, from the measurements in data/
reproduce: .venv/.ready  ## Rebuild every figure, table and key number, and check them against the paper
	$(PY) -m analysis.reproduce
figures: .venv/.ready  ## Rebuild the figures only
	$(PY) -m analysis.reproduce --only figures
tables: .venv/.ready  ## Rebuild the tables only
	$(PY) -m analysis.reproduce --only tables
figure-%: .venv/.ready  ## Rebuild one figure, such as figure-3
	$(PY) -m analysis.reproduce --only figure-$*
table-%: .venv/.ready  ## Rebuild one table, such as table-4
	$(PY) -m analysis.reproduce --only table-$*
cubic-check: .venv/.ready  ## Replay picoquic's CUBIC code (needs a C compiler)
	$(PY) -m analysis.cubic_check

# Raw recordings
download: .venv/.ready  ## Fetch one study's raw recordings. STUDY=quicgo-reset
	$(PY) -m analysis.measurements.fetch --study "$(STUDY)" --runs "$(RUNS)"
extract: .venv/.ready  ## Rebuild measurements from raw recordings. STUDY=quicgo-reset or INPUT=folder
	$(PY) -m analysis.measurements --study "$(STUDY)" --input "$(INPUT)" --runs "$(RUNS)"

# New experiments, inside a Linux VM
doctor:  ## Check whether this machine can run experiments
	python3 -m environment.doctor
demo: .venv/.ready  ## Run three quic-go downloads and plot them
	$(PY) -m experiments.runner --study demo --policy "$(POLICY)" --runs "$(RUNS)"
run: .venv/.ready  ## Run a study. STUDY=migration SENDER=quic-go ROUNDS=1 POLICY=paper
	$(PY) -m experiments.runner --study "$(STUDY)" --sender "$(SENDER)" --rounds "$(ROUNDS)" --policy "$(POLICY)" --runs "$(RUNS)"
analyze: .venv/.ready  ## Compare a new run with the published results. RUN=runs/<folder>
	$(PY) -m analysis.analyze "$(RUN)"

test: .venv/.ready  ## Run the offline tests
	$(PY) -m unittest discover -s tests -t .
test-live: .venv/.ready  ## Run the demo once as a test of everything. Use a disposable VM
	$(PY) -m experiments.runner --study demo --rounds 1 --policy "$(POLICY)" --runs "$(RUNS)"
clean:  ## Delete build/. Keeps runs/
	rm -rf build
