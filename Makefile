# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

.PHONY: qa-lint qa-unit qa-bats qa-lab qa-mutation qa-ci qa-all qa-clean clean

COMPOSE_FILE ?= docker-compose.qa.yml
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
COMPOSE_PARALLEL_LIMIT := 1
export QA_UID QA_GID COMPOSE_PARALLEL_LIMIT

qa-lint:
	@echo "🔍 [QA-11X] Python lint (ruff CC<=5, ruff format, mypy --strict, bandit, radon CC/MI Grade A) & CI adapter audit..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python bash -euo pipefail -c '\
		ruff check core tests && \
		ruff format --check core tests && \
		mypy --strict --cache-dir=/tmp/mypy-cache core tests && \
		bandit -q -c pyproject.toml -r core && \
		cc_out="$$(radon cc -s --min B core)" && { [ -z "$$cc_out" ] || { printf "Radon CC > A:\n%s\n" "$$cc_out" >&2; exit 1; }; } && \
		mi_out="$$(radon mi -s --min B core)" && { [ -z "$$mi_out" ] || { printf "Radon MI < A:\n%s\n" "$$mi_out" >&2; exit 1; }; } && \
		python3 core/validate_adapters.py --root /app --fleet-lock tests/lab/fixtures/nominal/fleet.lock.json'
	@echo "🔍 [QA-11X] Bash lint (QA-GIT-MODE-01, shellcheck -x, shfmt -i 2 -ci -d)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -euo pipefail -c 'test -x core/qa-11x-ci-runner.sh && shellcheck -s bash -x -S warning core/qa-11x-ci-runner.sh && shfmt -i 2 -ci -d core/qa-11x-ci-runner.sh'
	@echo "🔍 [QA-11X] GitHub Actions lint (actionlint)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" --profile ci run --rm -T -u "$(QA_UID):$(QA_GID)" qa-actionlint -color .github/workflows/ci.yml

qa-unit:
	@echo "🧪 [QA-11X] Python unit tests & coverage >= 95% (lines + branches)..."
	@mkdir -p .agents/.cache/coverage
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python pytest -o cache_dir=/tmp/pytest-cache -p no:deepeval --import-mode=importlib --strict-markers --cov=core --cov-branch --cov-fail-under=95 --cov-report=term-missing --cov-report=xml:.agents/.cache/coverage/python.xml --ignore=tests/lab tests/

qa-bats:
	@echo "🧪 [QA-11X] Multi-provider Bash tests & rootless kcov >= 95% (BATS)..."
	@mkdir -p .agents/.cache/coverage
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -c 'set -euo pipefail; kcov_tmp="/tmp"; kcov_out="/tmp/kcov-out"; parse_dir="/app/core"; include_dir="/app/core"; excl="/app/tests,/app/.agents/,/app/.git/,/app/graphify-out/,/app/coverage_report/"; printf "%s\n" "if [[ \"\$${KCOV_BASH_XTRACEFD:-}\" =~ ^[0-9]+\$$ ]] && [ -p \"/proc/\$${BASHPID}/fd/\$${KCOV_BASH_XTRACEFD}\" ]; then" "  PS4='\''kcov@\$$""{BASH_SOURCE}@\$$""{LINENO}@'\''" "  BASH_XTRACEFD=\"\$${KCOV_BASH_XTRACEFD}\"" "  set -x" "fi" >"$${kcov_tmp}/kcov-env.sh"; printf "#!/usr/bin/env bash\nexport -n BASH_XTRACEFD 2>/dev/null || unset BASH_XTRACEFD\nexport BASH_ENV=\"%s/kcov-env.sh\"\nexec bats \"\$$@\"\n" "$${kcov_tmp}" >"$${kcov_tmp}/run-bats.sh"; chmod +x "$${kcov_tmp}/run-bats.sh"; rm -rf "$${kcov_out}"; rc=0; env -u KCOV_BASH_XTRACEFD -u BASH_XTRACEFD -u BASH_ENV kcov --bash-dont-parse-binary-dir --bash-parse-files-in-dir="$${parse_dir}" --include-path="$${include_dir}" --exclude-pattern="$${excl}" -l 80,95 "$${kcov_out}" "$${kcov_tmp}/run-bats.sh" tests/bats >/tmp/bats-tap.log 2>/tmp/kcov-stderr.log || rc=$$?; cat /tmp/bats-tap.log; if [ "$${rc}" -ne 0 ]; then tail -n 40 /tmp/kcov-stderr.log >&2; exit "$${rc}"; fi; mkdir -p .agents/.cache/coverage && chmod 0700 .agents/.cache .agents/.cache/coverage; /usr/bin/python3 -c "import json, os, pathlib, re, sys; r = pathlib.Path(sys.argv[1]); out_xml = pathlib.Path(sys.argv[2]); jf = [p for p in sorted(r.rglob(\"coverage.json\")) if not p.parent.is_symlink()]; xf = [p for p in sorted(r.rglob(\"cobertura.xml\")) if not p.parent.is_symlink()]; mxf = [p for p in xf if p.parent.name == \"kcov-merged\"]; src_xml = (mxf[0] if mxf else xf[0]) if xf else None; src_xml is None and sys.exit(1); raw_xml = src_xml.read_text(encoding=\"utf-8\"); (\"<!ENTITY\" in raw_xml.upper() or re.search(r\"<!DOCTYPE[^>]*\[\", raw_xml, flags=re.I)) and sys.exit(\"Anti-XXE: XML con <!ENTITY o DTD interno rechazado.\"); san = re.sub(r\"<!DOCTYPE\s+coverage\s+[^\s[\]<>][^[\]<>]*>\r?\n?\", \"\", raw_xml, flags=re.I); out_xml.write_text(san, encoding=\"utf-8\"); os.chmod(out_xml, 0o600); ds = [json.loads(p.read_text(encoding=\"utf-8\")) for p in jf if p.parent.name == \"kcov-merged\"] or [json.loads(p.read_text(encoding=\"utf-8\")) for p in jf]; tot = sum(int(d.get(\"total_lines\", 0)) for d in ds); cov = sum(int(d.get(\"covered_lines\", 0)) for d in ds); pct = (cov * 100.0 / tot) if tot > 0 else 0.0; print(f\"Cobertura kcov: {pct:.2f}% ({cov}/{tot} lines, umbral >= 95.0%)\"); sys.exit(0 if pct >= 95.0 else 1)" "$${kcov_out}" ".agents/.cache/coverage/bash.xml"'

qa-lab:
	@echo "🧪 [QA-11X] Embedded offline laboratory (QA-LAB-11X-STD + R1/R6/zizmor mutants, < 60s, Zero-Footprint)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python python3 tests/lab/run-lab.py --json
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bats tests/lab/verify_providers.bats
	@echo "✅ [QA-11X] Embedded offline laboratory passed (Zero-Footprint)."

qa-mutation:
	@echo "👽 [QA-11X] Offline mutation testing (mutmut, MSI >= 80%)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e PYTHONPATH="" -e PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 qa-python bash -euo pipefail -c '\
		work="/tmp/mutmut-work"; \
		rm -rf "$$work" && mkdir -p "$$work"; \
		cp pyproject.toml .qa-11x.json docker-compose.qa.yml "$$work/"; \
		cp -r core tests templates azure-pipelines bitbucket forgejo jenkins circleci buildkite .github architecture schemas "$$work/"; \
		rm -rf "$$work/tests/bats" "$$work/tests/lab"; \
		cd "$$work"; \
		mutmut run || true; \
		res_file="/tmp/mutmut-results.txt"; \
		(mutmut results --all true >"$$res_file" 2>&1 || mutmut results >"$$res_file" 2>&1); \
		python3 -c "import re, sys; raw = sys.stdin.read(); keys = (\"killed\", \"survived\", \"timeout\", \"suspicious\", \"skipped\", \"not checked\", \"caught by type check\", \"no tests\"); alias = {\"not checked\": \"not_checked\", \"not_checked\": \"not_checked\", \"caught by type check\": \"killed\", \"no tests\": \"survived\"}; c = {\"killed\": 0, \"survived\": 0, \"timeout\": 0, \"suspicious\": 0, \"skipped\": 0, \"not_checked\": 0}; [c.__setitem__(alias.get(k, k), c[alias.get(k, k)] + 1) for ln in raw.splitlines() for k in (next((x for x in keys if ln.strip().lower().endswith(\": \" + x) or ln.strip().lower().endswith(\" \" + x)), None),) if k]; sum(c.values()) == 0 and [c.__setitem__(alias.get(k, k), c[alias.get(k, k)] + int(m.group(1))) for k in keys for m in re.finditer(r\"^\s*\" + re.escape(k) + r\"\s*:\s*(\d+)\s*(?:\r?\n|\Z)\", raw, re.I | re.M)]; k, sv, sp, to = c[\"killed\"], c[\"survived\"], c[\"suspicious\"], c[\"timeout\"]; ev = k + sv + sp; ev <= 0 and sys.exit(\"0 evaluable mutants\"); msi = (k / ev) * 100.0; tag = \"PASS\" if msi >= 80.0 else \"FAIL\"; print(f\"[qa-mutation] {tag} MSI={msi:.2f}% (min=80.0% | killed={k}, survived={sv}, suspicious={sp}, timeout={to})\"); sys.exit(0 if msi >= 80.0 else 1)" <"$$res_file"'
	@echo "✅ [QA-11X] Mutation gate >= 80% MSI certified."

qa-ci: qa-lint qa-unit qa-bats qa-lab
	@echo "✅ [QA-11X] Full CI parity suite passed (Python + Bash + Adapter audit + Lab + actionlint)."

qa-all: qa-lint qa-unit qa-bats
	@echo "✅ [QA-11X] Full serialized Rule Zero QA suite passed."

qa-clean:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" --profile "*" down --remove-orphans >/dev/null 2>&1 || \
		docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true
	@rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage .coverage.* coverage_report \
		mutants .mutmut-cache core/__pycache__ tests/__pycache__ tests/lab/__pycache__

clean: qa-clean
