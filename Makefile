PYTHON ?= python3
VENV ?= .venv
BIN := $(VENV)/bin
VENV_STAMP := $(VENV)/.installed

.DEFAULT_GOAL := help
.PHONY: help venv install dev test cov lint format typecheck setup config run run-headless replay validate interfaces providers doctor install-tools fix-capture install-service uninstall-service clean

help: ## Show this help.
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

venv: $(VENV_STAMP) ## Create the virtualenv and install the project with dev dependencies.

$(VENV_STAMP): pyproject.toml requirements.txt
	test -d $(VENV) || $(PYTHON) -m venv $(VENV)
	$(BIN)/python -m pip install --upgrade pip
	$(BIN)/python -m pip install -e ".[dev]"
	touch $(VENV_STAMP)

install: ## Install host tools, create the venv, and install netaresenal.
	./install.sh

dev: venv ## Alias for venv.

test: venv ## Run the test suite.
	$(BIN)/pytest

cov: venv ## Run tests with coverage.
	$(BIN)/pytest --cov=netaresenal --cov-report=term-missing

lint: venv ## Run Ruff.
	$(BIN)/ruff check src tests

format: venv ## Format with Ruff.
	$(BIN)/ruff format src tests

typecheck: venv ## Run mypy.
	$(BIN)/mypy src/netaresenal

setup: venv ## Open the shell and run guided first-run setup.
	$(BIN)/netaresenal setup

config: venv ## Open the shell (or use `netaresenal config --show`).
	$(BIN)/netaresenal config

run: venv ## Open the interactive shell (config, run, restart, events).
	$(BIN)/netaresenal shell

run-headless: venv ## Start the monitor without the interactive shell.
	$(BIN)/netaresenal run

replay: venv ## Replay the bundled fixture with the mock LLM.
	$(BIN)/netaresenal replay tests/fixtures/sample_packets.json --mock-llm

validate: venv ## Validate config without network calls.
	$(BIN)/netaresenal validate --offline

interfaces: venv ## List interfaces and detected USB adapters.
	$(BIN)/netaresenal interfaces

providers: venv ## Test every configured LLM provider connection.
	$(BIN)/netaresenal providers --check

doctor: venv ## Check host capture tools, permissions, and config.
	$(BIN)/netaresenal doctor

install-tools: ## Install host capture/wireless tools and fix permissions (sudo).
	sudo ./scripts/install_host_tools.sh

fix-capture: ## Alias for install-tools (compatibility).
	$(MAKE) install-tools

install-service: venv ## Install and start the headless systemd unit (sudo).
	@mkdir -p $(CURDIR)/data
	@sudo sed \
		-e 's|@USER@|$(shell id -un)|g' \
		-e 's|@WORKDIR@|$(CURDIR)|g' \
		scripts/netaresenal.service | sudo tee /etc/systemd/system/netaresenal.service >/dev/null
	@sudo systemctl daemon-reload
	@sudo systemctl enable --now netaresenal.service
	@echo "netaresenal.service installed. Logs: journalctl -u netaresenal -f"

uninstall-service: ## Stop and remove the systemd unit (sudo).
	@sudo systemctl disable --now netaresenal.service 2>/dev/null || true
	@sudo rm -f /etc/systemd/system/netaresenal.service
	@sudo systemctl daemon-reload
	@echo "netaresenal.service removed."

clean: ## Remove caches and generated runtime data.
	rm -rf .pytest_cache .ruff_cache .mypy_cache build dist *.egg-info
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f data/*.db data/*.db-wal data/*.db-shm data/*.jsonl data/*.log
