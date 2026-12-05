.PHONY: check

check:
	opa check --bundle tests/fixtures/agt/policy
	python -m ruff check src tests
	python -m ruff format --check src tests
	python -m pytest
