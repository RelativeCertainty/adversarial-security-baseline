PYTHON ?= python3
GO ?= go

.PHONY: help test sast fuzz-py redteam mutate pqc-demo go-test go-fuzz check

help:
	@echo "Adversarial Security Baseline — Portable Targets"
	@echo "  make test     - Run zero-dependency Python unittest suite (includes PQC risk scorer)"
	@echo "  make sast     - Run AST + Regex invariant SAST on python/"
	@echo "  make fuzz-py  - Run 600-case deterministic seeded SSRF property fuzzer"
	@echo "  make redteam  - Run API/MCP prompt-injection & AuthZ red-team harness"
	@echo "  make mutate   - Run surgical security-guard mutation auditor"
	@echo "  make pqc-demo - Run CBOM-optional PQC Risk Scorer worked examples"
	@echo "  make go-test  - Run Go race tests for urlguard"
	@echo "  make go-fuzz  - Run Go native testing.F fuzz target (5s)"
	@echo "  make check    - Run complete Python + Go baseline gate"

test:
	$(PYTHON) -m unittest discover -s tests -v

sast:
	$(PYTHON) python/invariant_sast.py --target python --rules rules/security_invariants.v1.yaml

fuzz-py:
	$(PYTHON) python/property_fuzz_template.py --seed 20260401 --cases 600

redteam:
	$(PYTHON) python/redteam_harness_template.py

mutate:
	$(PYTHON) python/guard_mutator.py --repo-root . --test-target tests.test_baseline.TestSSRFURLGuard

pqc-demo:
	$(PYTHON) python/pqc_risk_scorer.py --demo

go-test:
	cd go && $(GO) test -race -v ./...

go-fuzz:
	cd go && $(GO) test -fuzz=FuzzValidatePublicHTTPSURL -fuzztime=5s ./urlguard

check: test sast fuzz-py redteam mutate pqc-demo go-test go-fuzz
