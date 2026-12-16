# Adversarial Security Baseline

**Zero-Dependency Adversarial Security Baseline for Python 3.10+ and Go.**

A portable, deterministic, Apache-2.0 security verification baseline designed to run identically on **Windows, Linux, and macOS** — including air-gapped or locked-down enterprise developer workstations and CI runners where third-party binary downloads or external SaaS scanners are restricted.

---

## What Is Included

| Layer | Component | Purpose | Dependencies |
| --- | --- | --- | --- |
| **1. Invariant SAST** | `python/invariant_sast.py` + `rules/security_invariants.v1.yaml` | AST-based Python + regex JS/HTML invariant scanner (no `innerHTML`, no inline `on*=` handlers, no raw `urlopen`, no unsafe `yaml.load`, no `shell=True`, no `eval`/`exec`, no unbounded `.read()`, mandatory `json.dumps(..., allow_nan=False)`). Optional `semgrep` CLI adapter. | Python 3.10+ stdlib |
| **2. Hardened SSRF & URL Guard** | `python/ssrf_url_guard.py`, `go/urlguard/guard.go` | Reusable public-HTTPS egress guard blocking RFC 1918, loopback, link-local / cloud metadata, RFC 6598 CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6, NAT64, 6to4, Teredo, octal/hex/dword/shorthand IPv4, non-443 ports, `@` credentials, backslashes, BiDi/control chars, traversal (`..`, `%2e%2e`, `%252e`), and optional DNS-rebinding lookup validation. | Python stdlib / Go stdlib |
| **3. Seeded Property & Parser Fuzzer** | `python/property_fuzz_template.py` | 600-case deterministic seeded property fuzzer (SHA-256 counter-mode DRBG — identical corpus across OSes and Python versions). Verifies zero crashes, zero bypasses, zero false positives, and normalization idempotency. Optional `hypothesis` adapter hook. | Python 3.10+ stdlib |
| **4. Go Native Fuzz Target** | `go/urlguard/guard_test.go` | Idiomatic Go `testing.F` fuzz target (`FuzzValidatePublicHTTPSURL`) + race-checked unit test suite enforcing scheme/port pinning, IP validation, and idempotency invariants. | Standard Go 1.22+ |
| **5. API / MCP Red-Team Harness** | `python/redteam_harness_template.py` | Offline-first deterministic red-team probe suite testing tool gateways and MCP authorization boundaries against direct/indirect prompt injection, cross-tenant IDOR, role/tool escalation, secret exfiltration coercion, SSRF smuggling, and oversized payload DoS. | Python 3.10+ stdlib |
| **6. Surgical Guard Mutation Auditor** | `python/guard_mutator.py` | Proves your security tests actually catch regressions by injecting targeted single-point security-guard mutations into isolated temporary directories and running `sys.executable -m unittest`. Fails if any mutant survives. | Python 3.10+ stdlib |
| **7. Tamper-Evident Governance Receipts** | `schemas/AdversarialReceipt.v1.schema.json` | JSON Schema Draft 2020-12 contract and SHA-256 canonical digest emitter/verifier detecting any post-hoc modification to scan results, findings, or ruleset binding. | Python 3.10+ stdlib |

---

## Why Zero-Dependency Matters in Locked-Down Environments

Many engineering teams operate behind strict outbound proxies, restricted package registries, or managed Windows endpoints where `pip install`, `npm`, Docker daemons, or third-party scanner binaries cannot be pulled freely during local development or regulated CI runs.

This baseline removes that operational bottleneck:
- **100% Python 3.10+ standard library** (`ast`, `asyncio`, `hashlib`, `hmac`, `ipaddress`, `json`, `pathlib`, `re`, `tempfile`, `unicodedata`, `unittest`, `urllib.parse`).
- **100% Go standard library** (`net`, `net/netip`, `net/url`, `testing`).
- **Deterministic cross-platform execution:** uses a SHA-256 counter-mode DRBG instead of platform-varying PRNG streams, explicit UTF-8 I/O, POSIX-normalized relative receipt paths, and `sys.executable -m unittest` so Windows PowerShell, Linux bash, and macOS behave identically.
- **No silent telemetry or network calls:** every check executes completely offline by default.

---

## Quickstart

### Linux / macOS (bash)

```bash
# 1. Run the full zero-dependency Python unittest suite (SAST, SSRF, 600-case fuzzer, red-team, mutation audit)
python3 -m unittest discover -s tests -v

# 2. Run Invariant SAST and emit + verify a tamper-evident SHA-256 receipt
python3 python/invariant_sast.py --target python --rules rules/security_invariants.v1.yaml --receipt-out receipt-sast.json
python3 python/invariant_sast.py --verify-receipt receipt-sast.json

# 3. Run the deterministic 600-case seeded SSRF & parser property fuzzer
python3 python/property_fuzz_template.py --seed 20260401 --cases 600

# 4. Run the API/MCP prompt-injection & AuthZ red-team harness
python3 python/redteam_harness_template.py

# 5. Run the surgical security-guard mutation auditor
python3 python/guard_mutator.py --repo-root . --test-target tests.test_baseline.TestSSRFURLGuard

# 6. Run Go race tests and native testing.F fuzzing
cd go && go test -race -v ./... && go test -fuzz=FuzzValidatePublicHTTPSURL -fuzztime=5s ./urlguard
```

Or run everything via `make check`.

### Windows (PowerShell)

```powershell
# 1. Run the full zero-dependency Python unittest suite
py -3 -m unittest discover -s tests -v

# 2. Run Invariant SAST and emit + verify a tamper-evident SHA-256 receipt
py -3 python\invariant_sast.py --target python --rules rules\security_invariants.v1.yaml --receipt-out receipt-sast.json
py -3 python\invariant_sast.py --verify-receipt receipt-sast.json

# 3. Run the deterministic 600-case seeded SSRF & parser property fuzzer
py -3 python\property_fuzz_template.py --seed 20260401 --cases 600

# 4. Run the API/MCP prompt-injection & AuthZ red-team harness
py -3 python\redteam_harness_template.py

# 5. Run the surgical security-guard mutation auditor
py -3 python\guard_mutator.py --repo-root . --test-target tests.test_baseline.TestSSRFURLGuard

# 6. Run Go race tests and native testing.F fuzzing
Push-Location go
go test -race -v ./...
go test -fuzz=FuzzValidatePublicHTTPSURL -fuzztime=5s ./urlguard
Pop-Location
```

---

## Optional External Adapters

Every core control runs natively with zero third-party binaries. When your environment *does* allow external security tooling, you can layer optional adapters onto the exact same rules and harnesses:

- **Semgrep (`--adapter auto` or `--adapter semgrep`):** `rules/security_invariants.v1.yaml` is valid Semgrep YAML. `python/invariant_sast.py --adapter auto` automatically uses `semgrep` when present on `PATH` and falls back cleanly to the stdlib AST/regex engine when absent.
- **Hypothesis:** `python/property_fuzz_template.py` detects optional `hypothesis` availability via `has_optional_hypothesis()` so teams can pair coverage-guided shrinking with the deterministic stdlib corpus.
- **OPA (Open Policy Agent):** Teams enforcing Rego policy bundles can wrap `opa eval` inside the `evaluate_redteam_suite(evaluator)` callable in `python/redteam_harness_template.py` without changing a single probe definition.
- **Promptfoo:** The deterministic probes in `default_redteam_probes()` can be exported into Promptfoo test suites when live model evaluation is authorized.

---

## Standards & Control Mapping (Honest Scope)

| Standard | Control Area | Covered by This Baseline | Explicit Engineering Scope & Limitations |
| --- | --- | --- | --- |
| **NIST SSDF (SP 800-218)** | `PW.5` (Secure coding practices), `PW.7` (Code review & automated analysis), `PW.8` (Test executable code for vulnerabilities), `PS.2` (Verify release integrity) | Deterministic AST/regex SAST invariants, seeded Python + native Go fuzzing, guard mutation testing, and SHA-256 governance receipts bound to ruleset digests. | Does not replace dependency SBOM scanning, artifact code-signing PKI, or human architectural threat modeling. |
| **OWASP ASVS** | `V5` (Validation, Sanitization & Encoding), `V12` (Files & Resources / SSRF), `V13` (API & Web Service Security), `V14` (Configuration) | Hardened public-HTTPS URL & SSRF egress guards (IPv4/IPv6/CGNAT/obfuscated IP/traversal/BiDi), strict RFC 8259 JSON (`allow_nan=False`), bounded stream reads, and XSS/DOM sink invariants. | Requires callers to actually route outbound connections through the guard and pin resolved IPs at dial time to prevent TOCTOU DNS rebinding. |
| **OWASP Top 10 for LLM Applications** | `LLM01` (Prompt Injection), `LLM02` (Sensitive Information Disclosure), `LLM06` (Excessive Agency) | Deterministic API/MCP gateway red-team harness validating default-deny RBAC tool allowlists, strict tenant isolation, injection/override screening, payload caps, and SSRF parameter validation. | Pattern-based prompt screening is defense-in-depth, never a standalone security boundary; hard authorization, tenant isolation, and egress controls remain the primary enforcement layer. |

---

## Repository Layout

```text
.
├── .github/workflows/ci.yml              # Cross-platform CI (Ubuntu, Windows, macOS + Go fuzz)
├── LICENSE                               # Apache License 2.0 (Copyright 2026 Patrick Larsen)
├── Makefile                              # Portable local gate targets
├── README.md                             # Documentation and standards mapping
├── go/
│   ├── go.mod                            # Zero-dependency Go 1.22+ module
│   └── urlguard/
│       ├── guard.go                      # Hardened Go public-HTTPS URL & SSRF validator
│       └── guard_test.go                 # Table-driven race tests + FuzzValidatePublicHTTPSURL
├── python/
│   ├── __init__.py
│   ├── guard_mutator.py                  # Surgical security-guard mutation auditor
│   ├── invariant_sast.py                 # Stdlib AST/regex SAST + SHA-256 receipt verifier
│   ├── property_fuzz_template.py         # Deterministic 600-case seeded SSRF/parser fuzzer
│   ├── redteam_harness_template.py       # Offline API/MCP prompt-injection & AuthZ red-team harness
│   └── ssrf_url_guard.py                 # Hardened Python public-HTTPS URL & SSRF validator
├── rules/
│   └── security_invariants.v1.yaml       # Semgrep-compatible security invariant ruleset
├── schemas/
│   └── AdversarialReceipt.v1.schema.json # Draft 2020-12 tamper-evident receipt schema
└── tests/
    ├── __init__.py
    └── test_baseline.py                  # Zero-dependency Python unittest verification suite
```

---

## License

Copyright 2026 Patrick Larsen. Licensed under the [Apache License, Version 2.0](LICENSE).
