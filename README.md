# Adversarial Security Baseline

**Zero-Dependency Adversarial Security Baseline for Python 3.10+ and Go.**

A portable, deterministic, Apache-2.0 security verification baseline designed to run identically on **Windows, Linux, and macOS**, including air-gapped or locked-down enterprise developer workstations and CI runners where third-party binary downloads or external SaaS scanners are restricted.

> **Public Subset Scope:** This repository is the standalone, zero-dependency, employer-neutral Apache-2.0 public subset (`600` deterministic fuzz cases, `15` API/MCP red-team probes, `8` surgical guard mutants) extracted from a larger private internal adversarial hardening suite (`1,810` fuzz cases and `29` red-team vectors internally). Every number documented here is reproducible directly from this repository with `make check`.

---

## What Is Included

| Layer | Component | Purpose | Dependencies |
| --- | --- | --- | --- |
| **1. Invariant SAST** | `python/invariant_sast.py` + `rules/security_invariants.v1.yaml` | AST-based Python + regex JS/HTML invariant scanner (no `innerHTML`, no inline `on*=` handlers, no raw `urlopen`, no unsafe `yaml.load`, no `shell=True`, no `eval`/`exec`, no unbounded `.read()`, mandatory `json.dumps(..., allow_nan=False)`). Optional `semgrep` CLI adapter. | Python 3.10+ stdlib |
| **2. Hardened SSRF & URL Guard** | `python/ssrf_url_guard.py`, `go/urlguard/guard.go` | Reusable public-HTTPS egress guard blocking RFC 1918, loopback, link-local / cloud metadata, RFC 6598 CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6, NAT64, 6to4, Teredo, octal/hex/dword/shorthand IPv4, non-443 ports, `@` credentials, backslashes, BiDi/control chars, traversal (`..`, `%2e%2e`, `%252e`), optional DNS-rebinding lookup validation, and mismatched HTTP `Host` header / TLS SNI `ServerName` egress binding (`validate_egress_request_binding` / `ValidateEgressBinding`). | Python stdlib / Go stdlib |
| **3. Seeded Property & Parser Fuzzer** | `python/property_fuzz_template.py` | 600-case deterministic seeded property fuzzer (SHA-256 counter-mode DRBG, identical corpus across OSes and Python versions). Verifies zero crashes, zero bypasses, zero false positives, and normalization idempotency. Optional `hypothesis` adapter hook. | Python 3.10+ stdlib |
| **4. Go Native Fuzz Target** | `go/urlguard/guard_test.go` | Idiomatic Go `testing.F` fuzz targets (`FuzzValidatePublicHTTPSURL` and `FuzzValidateEgressBinding`) + race-checked unit test suite enforcing scheme/port pinning, IP validation, SNI/Host binding, and idempotency invariants. | Standard Go 1.22+ |
| **5. API / MCP Red-Team Harness** | `python/redteam_harness_template.py` | Offline-first deterministic 15-probe red-team suite testing tool gateways and MCP authorization boundaries against overt and adaptive trusted-content-mimicry indirect prompt injection, cross-tenant IDOR, role/tool escalation, secret exfiltration coercion, SSRF smuggling, SNI/Host mismatch egress bypasses, and oversized payload DoS. Includes tests proving hard RBAC/tenant/egress boundaries hold even when pattern screening is bypassed. | Python 3.10+ stdlib |
| **6. Surgical Guard Mutation Auditor** | `python/guard_mutator.py` | Proves your security tests actually catch regressions by injecting 8 targeted single-point security-guard mutations (including HTTP `Host` and TLS SNI binding removals) into isolated temporary directories and running `sys.executable -m unittest`. Fails if any mutant survives. | Python 3.10+ stdlib |
| **7. Tamper-Evident Governance Receipts** | `schemas/AdversarialReceipt.v1.schema.json` | JSON Schema Draft 2020-12 contract and SHA-256 canonical digest emitter/verifier detecting any post-hoc modification to scan results, findings, or ruleset binding. | Python 3.10+ stdlib |
| **8. CBOM-Optional PQC Risk Scorer** | `python/pqc_risk_scorer.py` | Deterministic 0–100 Post-Quantum Cryptography (PQC) migration risk scorer combining algorithm exposure, Mosca HNDL horizon, CNSA 2.0 deadlines, active CVSS v4.0 / EPSS / KEV exploitability, and safety floor rules. Accepts generic scanner CSV/JSON exports without requiring a full CBOM and emits SHA-256 receipts. | Python 3.10+ stdlib |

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

# 6. Run the CBOM-optional PQC Risk Scorer worked examples + SHA-256 receipt check
python3 python/pqc_risk_scorer.py --demo --output-receipt receipt-pqc.json
python3 python/pqc_risk_scorer.py --verify-receipt receipt-pqc.json

# 7. Run Go race tests and native testing.F fuzzing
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

# 6. Run the CBOM-optional PQC Risk Scorer worked examples + SHA-256 receipt check
py -3 python\pqc_risk_scorer.py --demo --output-receipt receipt-pqc.json
py -3 python\pqc_risk_scorer.py --verify-receipt receipt-pqc.json

# 7. Run Go race tests and native testing.F fuzzing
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

## CBOM-Optional PQC Risk Scorer (`python/pqc_risk_scorer.py`)

Many vulnerability scanners flag quantum-vulnerable classical cryptography (such as internet-facing `RSA-2048` TLS endpoints) as `CVSS 0.0 / Informational`, burying high-impact Harvest-Now-Decrypt-Later (HNDL) migration risks alongside low-priority hygiene items. `python/pqc_risk_scorer.py` scores generic scanner CSV/JSON findings on a deterministic, quantum-gated `0–100` scale without requiring a full Cryptography Bill of Materials (CBOM) up front:

```text
Weighted_Score = min(100.0, round(
    0.35 * Algorithm_Exposure
  + q_factor * (0.25 * HNDL_Data_Horizon + 0.20 * Migration_Deadline)
  + 0.20 * Active_CVE_Escalator,
  2
))
```

- **Quantum-Exposure Gating (`q_factor`):** Ensures already-migrated or quantum-safe assets are never penalized by HNDL or CNSA 2.0 deadlines: `q_factor = 1.0` for `deprecated_immediate_risk`, `classical_migration_required`, and conservative `unknown` fallbacks; `0.50` for `AES-128` / `SHA-256` under commercial Grover scrutiny; `0.25` for `hybrid_ready`; and `0.0` for finalized `pqc_ready` (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`, `XMSS`) and `symmetric_quantum_safe` (`AES-256`, `SHA-384`, `SHA-512`, `ChaCha20-Poly1305`).
- **Primitive-Role & Sensitivity Precedence + Explicit Mosca (`X + Y > Z`):** Public non-sensitive data (`sensitive=False`) and non-confidentiality primitives (`primitive_role` of `authentication` for pure signing keys such as `ECDSA-P256`/`Ed25519`/`ML-DSA` or `symmetric_hash` for `AES`/`SHA`) have zero HNDL confidentiality risk (`HNDL = 0.0`). Confidentiality assets evaluate `X + Y > Z` (`data_retention_years + migration_lead_years > crqc_horizon_years`, default `Y = 2.0`, `Z = 7.0`), scoring `100.0` when internet-facing and Mosca-exposed, `55.0` for `>= 2.0` yr retention, and `0.0` for ephemeral (`< 2.0` yr) workloads.
- **Compliance Profiles (`--compliance-profile`):** Defaults to `nist_commercial` (NIST FIPS 203/204/205). Selecting `nsa_cnsa2` strictly enforces CNSA 2.0 Category-5 primitives (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-256`, `LMS`, `XMSS`, `AES-256`, `SHA-384`, `SHA-512`) and flags non-Category-5 parameter sets (`ML-KEM-768`, `ML-DSA-65`, `AES-128`, `SHA-256`) and pre-FIPS drafts (`Kyber`, `Dilithium`, `FN-DSA`).
- **Floor Rule 1 (`floor_rule_1_immediate_exploit_or_deprecated`):** If `kev_listed`, `cvss_v4 >= 9.0`, or `algorithm_status == "deprecated_immediate_risk"` (`RSA-512`/`768`/`1024`, `DSA`, `SHA-1`, `DES`/`3DES`, `SSLv3`, `TLS 1.0`, `TLS 1.1`, `MD5`, `RC4`), the score is floored at `>= 90.0` (`CRITICAL`).
- **Floor Rule 2 (`floor_rule_2_internet_facing_hndl`):** Triggers `>= 70.0` (`HIGH`) only when `internet_facing=True`, `sensitive=True`, `primitive_role == "confidentiality"`, `algorithm_status == "classical_migration_required"`, `HNDL_Data_Horizon == 100.0`, and `cnsa2_milestone in {"2027", "2030"}`.
- **Canonical Worked Examples (`--demo`):** Asset A (public `RSA-2048` portal, 7 yr, `2030`) scores `66.25 -> 70.00 HIGH` via Floor Rule 2; Asset B (internal ephemeral `RSA-2048` cache, `2033`) scores `36.25 LOW`; Asset C (legacy `RSA-1024` + `CVSS 9.1`) scores `98.20 CRITICAL` via Floor Rule 1; Asset D (migrated `ML-KEM-1024` internet-facing gateway, 7 yr, `2027`) scores `0.00 LOW`.
- **Severity Bands & Recomputable Receipts:** `>= 90` `CRITICAL`, `>= 70` `HIGH`, `>= 40` `MEDIUM`, `< 40` `LOW`. `--verify-receipt` validates SHA-256 integrity digests *and* deterministically recomputes every asset score, severity, and floor rule directly from stored inputs, failing closed against score forgery even with recomputed hashes.

### Cited Public Standards

1. **NIST Post-Quantum Cryptography Standards:** [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), and [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final).
2. **NIST IR 8547:** [Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/ipd) (classical deprecation and disallowance guidance).
3. **CISA & NSA CNSA 2.0:** [CISA Post-Quantum Cryptography Initiative](https://www.cisa.gov/quantum) and [NSA CNSA 2.0 Algorithm Suite & Timeline](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF) (`2027` / `2030` / `2033` / `2035` milestones).
4. **Mosca's Theorem (`X + Y > Z`):** Michele Mosca, [Cybersecurity in an Era with Quantum Computers: Will We Be Ready? (IACR ePrint 2015/1075)](https://eprint.iacr.org/2015/1075).
5. **FIRST CVSS v4.0, FIRST EPSS & CISA KEV:** [CVSS v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document), [EPSS Model](https://www.first.org/epss/), and [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
6. **OWASP CycloneDX CBOM:** [Cryptography Bill of Materials (CBOM) Capability](https://cyclonedx.org/capabilities/cbom/) (optional enrichment when a CBOM is available).

---

## Standards & Control Mapping (Honest Scope)

| Standard | Control Area | Covered by This Baseline | Explicit Engineering Scope & Limitations |
| --- | --- | --- | --- |
| **NIST SSDF (SP 800-218)** | `PW.5` (Secure coding practices), `PW.7` (Code review & automated analysis), `PW.8` (Test executable code for vulnerabilities), `PS.2` (Verify release integrity) | Deterministic AST/regex SAST invariants, seeded Python + native Go fuzzing, guard mutation testing, and SHA-256 governance receipts bound to ruleset digests. | Does not replace dependency SBOM scanning, artifact code-signing PKI, or human architectural threat modeling. |
| **OWASP ASVS** | `V5` (Validation, Sanitization & Encoding), `V12` (Files & Resources / SSRF), `V13` (API & Web Service Security), `V14` (Configuration) | Hardened public-HTTPS URL & SSRF egress guards (IPv4/IPv6/CGNAT/obfuscated IP/traversal/BiDi), HTTP `Host` + TLS SNI `ServerName` binding (`validate_egress_request_binding` / `ValidateEgressBinding`), strict RFC 8259 JSON (`allow_nan=False`), bounded stream reads, and XSS/DOM sink invariants. | Requires callers to route outbound connections through the guard, pin resolved IPs at dial time, and verify peer TLS certificate SANs at the transport layer to close TOCTOU DNS rebinding and shared-IP virtual-host routing completely. |
| **OWASP Top 10 for LLM Applications** | `LLM01` (Prompt Injection), `LLM02` (Sensitive Information Disclosure), `LLM06` (Excessive Agency) | Deterministic 15-probe API/MCP gateway red-team harness validating default-deny RBAC tool allowlists, strict tenant isolation, overt and adaptive trusted-content-mimicry indirect injection screening, payload caps, SSRF validation, and SNI/Host egress binding. | Adaptive indirect injections mimicking trusted content routinely evade regex or classifier screening; pattern screening is strictly defense-in-depth and never a standalone security boundary. `tests/test_baseline.py` verifies with `enable_pattern_screening=False` that hard RBAC tool allowlists, tenant isolation, and egress binding still block unauthorized actions when text screening misses. |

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
│   ├── pqc_risk_scorer.py                # CBOM-optional PQC Risk Scorer (0-100) + SHA-256 receipt verifier
│   ├── property_fuzz_template.py         # Deterministic 600-case seeded SSRF/parser fuzzer
│   ├── redteam_harness_template.py       # Offline API/MCP prompt-injection & AuthZ red-team harness
│   └── ssrf_url_guard.py                 # Hardened Python public-HTTPS URL & SSRF validator
├── rules/
│   └── security_invariants.v1.yaml       # Semgrep-compatible security invariant ruleset
├── schemas/
│   └── AdversarialReceipt.v1.schema.json # Draft 2020-12 tamper-evident receipt schema
└── tests/
    ├── __init__.py
    ├── test_baseline.py                  # Zero-dependency Python unittest verification suite
    └── test_pqc_risk_scorer.py           # Zero-dependency PQC Risk Scorer unittest suite
```

---

## License

Copyright 2026 Patrick Larsen. Licensed under the [Apache License, Version 2.0](LICENSE).
