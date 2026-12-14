SHELL := /bin/bash
PYTHON ?= python3.12
PY ?= $(CURDIR)/.venv/bin/python
export SENTINEL_HOME ?= $(CURDIR)/.sentinel-private
export AWS_EC2_METADATA_DISABLED := true
export PYTHONDONTWRITEBYTECODE := 1
export EVIDENCE ?= $(CURDIR)/evidence/local
export DATABASE_URL ?= sqlite:///$(SENTINEL_HOME)/lab.db
.PHONY: doctor setup install build db-upgrade admin up data-verify train evaluate replay-public analyze test lint audit e2e test-postgres verify aws-check-readonly compose-test
doctor:
	@$(PYTHON) --version && node --version && npm --version
	@command -v pg_dump && command -v pg_restore
install:
	$(PYTHON) -m venv .venv
	"$(PY)" -m pip install -r backend/requirements.txt
	cd frontend && npm ci --ignore-scripts
setup: install
	$(MAKE) build
build:
	cd frontend && npm run build
db-upgrade:
	mkdir -p -m 700 "$(SENTINEL_HOME)"
	"$(PY)" backend/manage.py migrate
admin: db-upgrade
	"$(PY)" backend/manage.py first-admin
up:
	"$(PY)" -m uvicorn --app-dir backend app.main:app --host 127.0.0.1 --port 8765 --no-access-log
data-verify:
	mkdir -p "$(EVIDENCE)"
	"$(PY)" mission/probes/public_data.py --fetch --cache "$(SENTINEL_HOME)/public" > "$(EVIDENCE)/corpus.json"
train: data-verify
	@test "$$WORKSPACE" != live
	"$(PY)" backend/study.py train > "$(EVIDENCE)/train.json"
evaluate:
	mkdir -p "$(EVIDENCE)"
	"$(PY)" backend/study.py evaluate > "$(EVIDENCE)/evaluation.json"
	"$(PY)" qa/slices.py > "$(EVIDENCE)/slices.json"
replay-public:
	"$(PY)" backend/manage.py replay --lot train
analyze:
	"$(PY)" backend/manage.py analyze
test:
	mkdir -p "$(EVIDENCE)"
	cd backend && "$(PY)" -m pytest -q --cov=app --cov-report=term --junitxml="$(EVIDENCE)/backend.xml"
	cd frontend && npm test -- --reporter=junit --outputFile="$(EVIDENCE)/frontend.xml"
lint:
	ruff check --select E9,F63,F7,F82 backend qa
	cd frontend && npm run typecheck
audit:
	pip-audit --disable-pip --no-deps -r backend/requirements.txt
	cd frontend && npm audit
e2e test-postgres:
	"$(PY)" qa/acceptance.py
compose-test:
	PG_SECRET=buildonly docker compose -p ctsentinelqa build api
	"$(PY)" qa/compose_test.py
verify:
	"$(PYTHON)" qa/verify.py
aws-check-readonly:
	@test "$$WORKSPACE" = live && test "$$AWS_ENABLED" = true && test "$$CONFIRM_READ" = yes
	"$(PY)" backend/manage.py aws-check --confirm
