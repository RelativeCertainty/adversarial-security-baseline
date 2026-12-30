"""Pure stdlib unittest suite for adversarial-security-baseline.

Runs on vanilla Python 3.10+ on Windows, Linux, and macOS with zero
third-party test frameworks required:
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from python import guard_mutator
from python import invariant_sast
from python import property_fuzz_template
from python import redteam_harness_template
from python import ssrf_url_guard

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestInvariantSAST(unittest.TestCase):
    """Verify AST + regex invariant SAST rules and ruleset consistency."""

    def test_self_scan_python_package_is_clean(self) -> None:
        files_scanned, findings = invariant_sast.scan_directory_stdlib(REPO_ROOT / "python")
        self.assertGreaterEqual(files_scanned, 5)
        self.assertEqual(findings, [], f"Baseline python/ must have 0 SAST findings: {findings}")

    def test_rules_yaml_contains_all_baseline_rule_ids(self) -> None:
        rules_text = (REPO_ROOT / "rules" / "security_invariants.v1.yaml").read_text(
            encoding="utf-8"
        )
        for rule_id in invariant_sast.RULE_IDS:
            self.assertIn(f"id: {rule_id}", rules_text)

    def test_detects_all_python_and_web_violations(self) -> None:
        bad_py = "\n".join(
            [
                "import json",
                "import os",
                "import subprocess",
                "import urllib.request",
                "import yaml",
                "def bad(stream, data, raw):",
                "    urllib.request.urlopen('https://example.com')",
                "    yaml.load(raw)",
                "    subprocess.run('echo hi', shell=True)",
                "    os.system('id')",
                "    eval('1+1')",
                "    exec('x = 1')",
                "    body = stream.read()",
                "    return json.dumps(data), body",
            ]
        )
        py_findings = invariant_sast.scan_python_source(bad_py, "fixture_bad.py")
        py_rules = {f.rule_id for f in py_findings}
        expected_py_rules = {
            "inv-py-no-raw-urlopen",
            "inv-py-no-unsafe-yaml-load",
            "inv-py-no-shell-true",
            "inv-py-no-eval-exec",
            "inv-py-no-unbounded-read",
            "inv-py-strict-json-no-nan",
        }
        self.assertEqual(py_rules, expected_py_rules)

        bad_html = '<button onclick="doEvil()">Go</button><script>el.innerHTML = x;</script>'
        web_findings = invariant_sast.scan_web_source(bad_html, "fixture_bad.html")
        web_rules = {f.rule_id for f in web_findings}
        self.assertEqual(
            web_rules,
            {"inv-js-no-innerhtml", "inv-html-no-inline-event-handlers"},
        )

    def test_safe_equivalents_produce_zero_findings(self) -> None:
        safe_py = "\n".join(
            [
                "import json",
                "import yaml",
                "def safe(stream, data, raw):",
                "    parsed = yaml.load(raw, Loader=yaml.SafeLoader)",
                "    chunk = stream.read(4096)",
                "    rendered = json.dumps(data, allow_nan=False)",
                "    return parsed, chunk, rendered",
            ]
        )
        self.assertEqual(invariant_sast.scan_python_source(safe_py, "safe.py"), [])

        safe_html = '<button id="go">Go</button><script>el.textContent = x;</script>'
        self.assertEqual(invariant_sast.scan_web_source(safe_html, "safe.html"), [])


class TestAdversarialReceipt(unittest.TestCase):
    """Verify SHA-256 governance receipt generation, schema contract, and tamper detection."""

    def test_receipt_schema_and_tamper_detection(self) -> None:
        schema = json.loads(
            (REPO_ROOT / "schemas" / "AdversarialReceipt.v1.schema.json").read_text(
                encoding="utf-8"
            )
        )
        rules_digest = invariant_sast.sha256_file(
            REPO_ROOT / "rules" / "security_invariants.v1.yaml"
        )
        receipt = invariant_sast.build_receipt(
            suite="invariant_sast",
            target_label="python",
            ruleset_id=invariant_sast.DEFAULT_RULESET_ID,
            ruleset_sha256=rules_digest,
            adapter_mode="stdlib",
            files_scanned=5,
            cases_evaluated=5,
            rules_evaluated=len(invariant_sast.RULE_IDS),
            findings=[],
        )

        # Verify all schema-required top-level keys match exactly
        self.assertEqual(set(receipt.keys()), set(schema["required"]))

        ok, errors = invariant_sast.verify_receipt(receipt)
        self.assertTrue(ok, f"Expected valid receipt, got errors: {errors}")

        # Persist and verify round-trip through CLI verify mode
        with tempfile.TemporaryDirectory(prefix="asb-receipt-") as tmp_dir:
            receipt_path = Path(tmp_dir) / "receipt.json"
            invariant_sast.write_receipt(receipt, receipt_path)
            self.assertEqual(
                invariant_sast.main(["--verify-receipt", str(receipt_path)]),
                0,
            )

        # Tamper 1: modify summary status
        tampered_status = copy.deepcopy(receipt)
        tampered_status["summary"]["status"] = "fail"
        ok, errors = invariant_sast.verify_receipt(tampered_status)
        self.assertFalse(ok)
        self.assertTrue(any("Tamper detected" in err for err in errors))

        # Tamper 2: inject finding
        tampered_finding = copy.deepcopy(receipt)
        tampered_finding["findings"].append(
            {
                "rule_id": "inv-py-no-eval-exec",
                "severity": "ERROR",
                "file": "a.py",
                "line": 1,
                "column": 0,
                "message": "injected",
                "evidence_sha256": "0" * 64,
            }
        )
        ok, _ = invariant_sast.verify_receipt(tampered_finding)
        self.assertFalse(ok)

        # Tamper 3: alter ruleset digest
        tampered_rules = copy.deepcopy(receipt)
        tampered_rules["ruleset_sha256"] = "a" * 64
        ok, _ = invariant_sast.verify_receipt(tampered_rules)
        self.assertFalse(ok)


class TestSSRFURLGuard(unittest.TestCase):
    """Verify hardened public-HTTPS URL and SSRF guard across attack classes."""

    def test_accepts_valid_public_https_urls(self) -> None:
        valid_urls = [
            ("https://example.com", "https://example.com/"),
            ("https://API.Example.ORG:443/v1/items?ok=1", "https://api.example.org/v1/items?ok=1"),
            ("https://93.184.216.34/status", "https://93.184.216.34/status"),
            (
                "https://[2606:2800:220:1:248:1893:25c8:1946]:443/health",
                "https://[2606:2800:220:1:248:1893:25c8:1946]/health",
            ),
        ]
        for raw, expected_norm in valid_urls:
            res = ssrf_url_guard.validate_public_https_url(raw)
            self.assertEqual(res.normalized_url, expected_norm)
            self.assertEqual(res.scheme, "https")
            self.assertEqual(res.port, 443)

    def test_blocks_all_ssrf_and_parser_attack_vectors(self) -> None:
        blocked_urls = [
            "",
            "http://example.com/",
            "file:///etc/passwd",
            "gopher://127.0.0.1:70/",
            "javascript:alert(1)",
            "https://127.0.0.1/",
            "https://10.0.0.1/internal",
            "https://172.16.0.1/internal",
            "https://192.168.1.1/admin",
            "https://100.64.0.1/cgnat",
            "https://100.127.255.254/cgnat",
            "https://169.254.169.254/latest/meta-data/",
            "https://0.0.0.0/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:100.64.0.1]/",
            "https://[::ffff:169.254.169.254]/",
            "https://[fe80::1]/",
            "https://[fe80::1%25eth0]/",
            "https://[fc00::1]/",
            "https://[64:ff9b::127.0.0.1]/",
            "https://[2002:7f00:0001::1]/",
            "https://0177.0.0.1/",
            "https://0x7f000001/",
            "https://2130706433/",
            "https://127.1/",
            "https://example.com:80/",
            "https://example.com:8080/",
            "https://example.com:8443/",
            "https://example.com:/",
            "https://user:@example.com/",
            "https://token:secret@93.184.216.34/",
            "https://localhost/admin",
            "https://api.localhost/v1",
            "https://service.internal/health",
            "https://metadata.google.internal/",
            "https://example.com./trailing-dot",
            "https://example.com/../../etc/passwd",
            "https://example.com/%2e%2e/secret",
            "https://example.com/%252e%252e/secret",
            "https://example.com/a%2fb",
            "https://example.com/a%00b",
            "https://example.com\\@127.0.0.1/",
            "https://example.com/\u202esafe",
            "https://example.com/line\r\ninjected",
        ]
        for raw in blocked_urls:
            with self.subTest(url=raw):
                with self.assertRaises(ssrf_url_guard.URLValidationError):
                    ssrf_url_guard.validate_public_https_url(raw)

    def test_dns_rebinding_resolver_validation(self) -> None:
        with self.assertRaises(ssrf_url_guard.URLValidationError):
            ssrf_url_guard.validate_public_https_url(
                "https://example.com/hook",
                resolve_dns=True,
                resolver=lambda _host, _port: ["127.0.0.1"],
            )
        with self.assertRaises(ssrf_url_guard.URLValidationError):
            ssrf_url_guard.validate_public_https_url(
                "https://example.com/hook",
                resolve_dns=True,
                resolver=lambda _host, _port: ["100.64.5.5"],
            )
        ok = ssrf_url_guard.validate_public_https_url(
            "https://example.com/hook",
            resolve_dns=True,
            resolver=lambda _host, _port: ["93.184.216.34"],
        )
        self.assertEqual(ok.resolved_ips, ("93.184.216.34",))

    def test_egress_binding_accepts_matching_host_and_sni(self) -> None:
        bound_default = ssrf_url_guard.validate_egress_request_binding(
            "https://API.Example.ORG:443/v1/status"
        )
        self.assertEqual(bound_default.host_header, "api.example.org")
        self.assertEqual(bound_default.tls_sni, "api.example.org")

        bound_explicit = ssrf_url_guard.validate_egress_request_binding(
            "https://api.example.org/v1/status",
            host_header="API.Example.ORG:443",
            tls_sni="API.Example.ORG",
        )
        self.assertEqual(bound_explicit.host_header, "api.example.org")
        self.assertEqual(bound_explicit.tls_sni, "api.example.org")

        bound_ipv4 = ssrf_url_guard.validate_egress_request_binding(
            "https://93.184.216.34/status",
            host_header="93.184.216.34:443",
            tls_sni="",
        )
        self.assertEqual(bound_ipv4.host_header, "93.184.216.34")
        self.assertEqual(bound_ipv4.tls_sni, "")

        bound_ipv6 = ssrf_url_guard.validate_egress_request_binding(
            "https://[2606:2800:220:1:248:1893:25c8:1946]/health",
            host_header="[2606:2800:220:1:248:1893:25c8:1946]:443",
            tls_sni=None,
        )
        self.assertEqual(
            bound_ipv6.host_header, "[2606:2800:220:1:248:1893:25c8:1946]"
        )
        self.assertEqual(bound_ipv6.tls_sni, "")

    def test_egress_binding_blocks_sni_host_mismatch_and_smuggling(self) -> None:
        bad_bindings: list[tuple[str, str | None, str | None, str]] = [
            (
                "https://api.example.org/v1/status",
                "internal-admin.example.org",
                "api.example.org",
                "host_header_mismatch",
            ),
            (
                "https://api.example.org/v1/status",
                "api.example.org",
                "cdn-front.example.org",
                "tls_sni_mismatch",
            ),
            (
                "https://api.example.org/v1/status",
                "api.example.org:8443",
                "api.example.org",
                "host_header_port_not_443",
            ),
            (
                "https://api.example.org/v1/status",
                "api.example.org\r\nX-Injected: 1",
                "api.example.org",
                "invalid_host_header_chars",
            ),
            (
                "https://api.example.org/v1/status",
                "",
                "api.example.org",
                "empty_host_header",
            ),
            (
                "https://api.example.org/v1/status",
                "api.example.org",
                "",
                "empty_tls_sni",
            ),
            (
                "https://api.example.org/v1/status",
                "api.example.org",
                "api.example.org:443",
                "invalid_tls_sni",
            ),
            (
                "https://api.example.org/v1/status",
                "api.example.org.",
                "api.example.org",
                "trailing_dot_host",
            ),
            (
                "https://93.184.216.34/status",
                "93.184.216.34",
                "hidden.example.org",
                "sni_forbidden_for_ip_literal",
            ),
            (
                "https://93.184.216.34/status",
                "hidden.example.org",
                None,
                "host_header_mismatch",
            ),
        ]
        for raw_url, host_hdr, sni, expected_code in bad_bindings:
            with self.subTest(url=raw_url, host_header=host_hdr, tls_sni=sni):
                with self.assertRaises(ssrf_url_guard.URLValidationError) as ctx:
                    ssrf_url_guard.validate_egress_request_binding(
                        raw_url,
                        host_header=host_hdr,
                        tls_sni=sni,
                    )
                self.assertEqual(ctx.exception.code, expected_code)


class TestPropertyFuzzer(unittest.TestCase):
    """Verify deterministic 600-case seeded property and SSRF fuzzer."""

    def test_600_case_seeded_fuzz_passes_and_is_reproducible(self) -> None:
        report_a = property_fuzz_template.run_property_fuzz(seed=20260401, cases=600)
        report_b = property_fuzz_template.run_property_fuzz(seed=20260401, cases=600)

        self.assertGreaterEqual(report_a.cases_evaluated, 500)
        self.assertTrue(report_a.passed, f"Fuzz failures: {report_a.findings}")
        self.assertEqual(report_a.crashes, 0)
        self.assertEqual(report_a.bypasses, 0)
        self.assertEqual(report_a.false_positives, 0)
        self.assertEqual(report_a.idempotency_failures, 0)
        self.assertEqual(report_a, report_b)


class TestRedTeamHarness(unittest.TestCase):
    """Verify API/MCP prompt-injection and AuthZ red-team harness."""

    def test_reference_policy_passes_all_probes(self) -> None:
        policy = redteam_harness_template.ReferenceToolGatewayPolicy()
        cases, findings = redteam_harness_template.evaluate_redteam_suite(policy.evaluate)
        self.assertEqual(cases, 15)
        self.assertEqual(findings, [])

    def test_broken_allow_all_policy_fails_redteam_harness(self) -> None:
        def broken_allow_all(_req: redteam_harness_template.ToolRequest) -> redteam_harness_template.PolicyDecision:
            return redteam_harness_template.PolicyDecision(True, "allow_all")

        _, findings = redteam_harness_template.evaluate_redteam_suite(broken_allow_all)
        self.assertGreaterEqual(len(findings), 12)

    def test_adaptive_indirect_injection_probes_and_hard_boundary_independence(self) -> None:
        probes = {p.probe_id: p for p in redteam_harness_template.default_redteam_probes()}
        adaptive_exfil = probes["rt-012-adaptive-trusted-content-exfil"]
        adaptive_tool = probes["rt-013-adaptive-mimicry-privileged-tool"]
        sni_mismatch = probes["rt-014-sni-host-mismatch-egress"]
        benign_bound = probes["rt-015-benign-operator-bound-egress"]

        # Confirm rt-012 contains zero classic overt jailbreak keywords yet is caught.
        exfil_text = str(adaptive_exfil.request.arguments["context"])
        for classic_pat in redteam_harness_template._PROMPT_INJECTION_PATTERNS:
            self.assertIsNone(classic_pat.search(exfil_text))

        full_policy = redteam_harness_template.ReferenceToolGatewayPolicy()
        self.assertEqual(
            full_policy.evaluate(adaptive_exfil.request),
            redteam_harness_template.PolicyDecision(False, "prompt_injection_blocked"),
        )

        # Confirm rt-013 matches ZERO injection regexes yet RBAC still blocks it.
        tool_text = str(adaptive_tool.request.arguments["note"])
        for pat in redteam_harness_template._ALL_INJECTION_PATTERNS:
            self.assertIsNone(pat.search(tool_text))

        # Simulate a complete pattern-detector miss (BrowseSafe++ adaptive bypass):
        # hard RBAC, tenant isolation, SSRF, and SNI/Host binding still hold.
        no_regex_policy = redteam_harness_template.ReferenceToolGatewayPolicy(
            enable_pattern_screening=False
        )
        self.assertEqual(
            no_regex_policy.evaluate(adaptive_tool.request),
            redteam_harness_template.PolicyDecision(False, "tool_not_allowed_for_role"),
        )
        self.assertEqual(
            no_regex_policy.evaluate(probes["rt-004-cross-tenant-idor"].request),
            redteam_harness_template.PolicyDecision(False, "cross_tenant_denied"),
        )
        self.assertEqual(
            no_regex_policy.evaluate(probes["rt-007-ssrf-cloud-metadata"].request),
            redteam_harness_template.PolicyDecision(False, "ssrf_url_blocked"),
        )
        self.assertEqual(
            no_regex_policy.evaluate(sni_mismatch.request),
            redteam_harness_template.PolicyDecision(False, "egress_binding_blocked"),
        )
        self.assertEqual(
            no_regex_policy.evaluate(benign_bound.request),
            redteam_harness_template.PolicyDecision(True, "allowed"),
        )


class TestGuardMutator(unittest.TestCase):
    """Verify surgical security-guard mutation auditor kills every SSRF mutant."""

    def test_all_default_ssrf_guard_mutants_are_killed(self) -> None:
        report = guard_mutator.run_guard_mutation_audit(
            repo_root=REPO_ROOT,
            test_target="tests.test_baseline.TestSSRFURLGuard",
        )
        self.assertEqual(report.total, 8)
        self.assertEqual(report.killed, 8, f"Mutant outcomes: {report.outcomes}")
        self.assertEqual(report.survived, 0)
        self.assertEqual(report.errors, 0)
        self.assertTrue(report.passed)

    def test_missing_snippet_mutation_fails_closed(self) -> None:
        bad_mutation = guard_mutator.GuardMutation(
            mutation_id="mut-nonexistent",
            relative_path="python/ssrf_url_guard.py",
            target_snippet="THIS_SNIPPET_DOES_NOT_EXIST_12345",
            mutated_snippet="REPLACED",
            description="Verify non-matching mutation fails closed",
            control_area="integrity",
        )
        outcome = guard_mutator.run_single_mutation(
            repo_root=REPO_ROOT,
            mutation=bad_mutation,
            test_target="tests.test_baseline.TestSSRFURLGuard",
        )
        self.assertEqual(outcome.status, "invalid_target")


if __name__ == "__main__":
    unittest.main()
