# Developer tasks. Nothing here needs root; container tests need Docker.
PYTHON ?= python3
export PYTHONPATH := $(CURDIR)/src

.PHONY: help docs test lint check-public test-container container-clean hooks deb clean

help:
	@echo "make test            unit tests (no root, no network)"
	@echo "make lint            ruff and shellcheck, when installed"
	@echo "make docs            docs/cli.md, man pages and completion scripts from the parser"
	@echo "make check-public    look for private values in tracked files"
	@echo "make test-container  runtime tests in Docker against a fake upstream"
	@echo "make deb             dist/proxyctl_VERSION_all.deb (VERSION=... to override)"
	@echo "make hooks           install the pre-commit hook (check-public)"

test:
	$(PYTHON) -m unittest discover -s tests/unit -t . $(if $(V),-v,)

lint:
	@if command -v ruff >/dev/null; then ruff check src tests tools; else echo "ruff not installed, skipped"; fi
	@if command -v shellcheck >/dev/null; then shellcheck tools/pre-commit tests/container/*.sh packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm install-macos.sh packaging/macos/proxyctl packaging/macos/uninstall.sh packaging/macos/guard-off.sh; else echo "shellcheck not installed, skipped"; fi

docs:
	$(PYTHON) tools/gen_docs.py

check-public:
	$(PYTHON) tools/check_public.py

test-container:
	tests/container/run.sh

container-clean:
	tests/container/run.sh --clean

deb:
	$(PYTHON) tools/build_deb.py $(if $(VERSION),--version $(VERSION),)

hooks:
	ln -sf ../../tools/pre-commit .git/hooks/pre-commit

clean:
	rm -rf build dist src/*.egg-info .ruff_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
