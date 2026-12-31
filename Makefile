# Developer entry points. Run `make help` for the list.
# Variables in .env (if present) are exported to every recipe.
-include .env
export

# CI overrides this with "uv run --no-sync" to keep the Django version it installed.
RUN ?= uv run
# Module:minimum percent, checked against the last ``make test``. The total has its own gate.
COVERAGE_FLOORS = tenancy:90 org:88 authz:84 delegation:83 audit:82 contrib:88 testing:85

# The superuser in POSTGRES_USER is only for pytest and `make db-init`. Everything else connects as
# the migrator, which owns the tables, or as the application role, which RLS applies to.
AS_MIGRATOR = POSTGRES_USER="$(POSTGRES_MIGRATOR_USER)" POSTGRES_PASSWORD="$(POSTGRES_MIGRATOR_PASSWORD)"
AS_APP = POSTGRES_USER="$(POSTGRES_APP_USER)" POSTGRES_PASSWORD="$(POSTGRES_APP_PASSWORD)"
SAAS = PYTHONPATH=examples/saas SAAS_POSTGRES_DB=tenant_plane_saas SAAS_BASE_DOMAIN=saas.localhost

.DEFAULT_GOAL := help
.PHONY: help install db-up db-down db-init migrate run seed-saas run-saas fmt lint format-check typecheck imports \
	migrations-check test coverage-floors test-app-role tenancy-only-check examples-check audit check

help: ## Show available targets
	@grep -h -E '^[a-zA-Z_-]+:.*?## ' Makefile | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'

install: ## Install all dependencies, including dev, into .venv
	uv sync

db-up: ## Start PostgreSQL 18 via Docker Compose
	docker compose up -d --wait db
	$(MAKE) db-init

db-init: ## Create/update the migrator and application roles and the example databases
	@set -e; for file in 01-roles 02-ums-db 03-saas-db; do \
		docker compose exec -T db psql -v ON_ERROR_STOP=1 -U "$(POSTGRES_USER)" -d "$(POSTGRES_DB)" \
			-f /docker-entrypoint-initdb.d/$$file.sql; \
	done

db-down: ## Stop PostgreSQL
	docker compose down

migrate: ## Apply migrations to the development database
	$(AS_MIGRATOR) uv run python manage.py migrate

run: ## Run the Django development server
	$(AS_APP) uv run python manage.py runserver

seed-saas: ## Migrate and seed the SaaS example, and check its RLS as the application role
	$(SAAS) $(AS_MIGRATOR) $(RUN) python examples/saas/manage.py migrate
	$(SAAS) $(AS_APP) $(RUN) python examples/saas/manage.py seed_demo
	$(SAAS) $(AS_APP) $(RUN) python examples/saas/manage.py tenant_plane_check_rls

run-saas: seed-saas ## Seed and serve the SaaS example at http://acme.saas.localhost:8000/
	$(SAAS) $(AS_APP) $(RUN) python examples/saas/manage.py runserver

fmt: ## Format code with ruff
	uv run ruff format

lint: ## Lint with ruff (auto-fixing is off; see pre-commit for --fix)
	uv run ruff check

format-check: ## Fail if formatting would change files
	uv run ruff format --check

typecheck: ## Type-check with mypy (strict for src/tenant_plane)
	uv run mypy

imports: ## Enforce the architecture import contracts
	uv run lint-imports

migrations-check: ## Fail on missing migrations and run Django system checks
	uv run python manage.py makemigrations --check --dry-run
	uv run python manage.py check

test: ## Run tests with coverage (threshold set in pyproject.toml)
	uv run pytest

coverage-floors: ## Per-module coverage minimums, from the last test run
	@status=0; for entry in $(COVERAGE_FLOORS); do \
		module=$${entry%:*}; floor=$${entry#*:}; echo "== $$module (at least $$floor%)"; \
		$(RUN) coverage report --include="*/tenant_plane/$$module/*" --fail-under=$$floor \
			| tail -n 3 || status=1; \
	done; exit $$status

test-app-role: ## Run the core suites as a database role that is subject to RLS
	TENANT_PLANE_TEST_AS_APP_ROLE=1 $(RUN) pytest --no-cov \
		tests/tenancy tests/org tests/authz tests/delegation tests/contrib

tenancy-only-check: ## Install the built wheel alone and use only the tenancy app
	@dir=$$(mktemp -d) && trap 'rm -rf "$$dir"' EXIT && set -e && \
		uv build --quiet --wheel --out-dir "$$dir/dist" && \
		uv venv --quiet "$$dir/venv" && \
		uv pip install --quiet --python "$$dir/venv/bin/python" "$$dir"/dist/*.whl && \
		"$$dir/venv/bin/python" -I tests/install/tenancy_only.py

examples-check: ## Check migrations, system checks, and tests for example consumers
	PYTHONPATH=examples/ums UMS_POSTGRES_DB=tenant_plane_ums uv run python examples/ums/manage.py makemigrations --check --dry-run
	PYTHONPATH=examples/ums UMS_POSTGRES_DB=tenant_plane_ums uv run python examples/ums/manage.py check
	PYTHONPATH=examples/ums UMS_POSTGRES_DB=tenant_plane_ums uv run pytest -o DJANGO_SETTINGS_MODULE=ums_project.settings -o addopts="-n auto" examples/ums/tests
	PYTHONPATH=examples/saas SAAS_POSTGRES_DB=tenant_plane_saas uv run python examples/saas/manage.py makemigrations --check --dry-run
	PYTHONPATH=examples/saas SAAS_POSTGRES_DB=tenant_plane_saas uv run python examples/saas/manage.py check
	PYTHONPATH=examples/saas SAAS_POSTGRES_DB=tenant_plane_saas uv run pytest -o DJANGO_SETTINGS_MODULE=saas_project.settings -o addopts="-n auto" examples/saas/tests

audit: ## Scan locked dependencies for known vulnerabilities
	uv export --frozen --no-emit-project --no-hashes --all-groups | uv run --frozen pip-audit -r /dev/stdin

check: format-check lint typecheck imports migrations-check test coverage-floors test-app-role tenancy-only-check examples-check ## Run every check (what CI runs)
