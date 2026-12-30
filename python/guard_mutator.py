#!/usr/bin/env python3
"""Surgical Security-Guard Mutation Auditor (zero third-party dependencies).

Proves that security unit tests actually detect real regressions by applying
targeted single-point mutations to a temporary isolated copy of the repository
(never touching the live working tree), running `sys.executable -m unittest`
cross-platform (Windows, Linux, macOS), and verifying every mutant is KILLED.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

try:
    from python.invariant_sast import (
        Finding,
        build_receipt,
        sha256_text,
        write_receipt,
    )
except ImportError:
    from invariant_sast import (
        Finding,
        build_receipt,
        sha256_text,
        write_receipt,
    )

COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    "__pycache__",
    "*.pyc",
    ".mypy_cache",
    ".pytest_cache",
    ".venv",
    "venv",
    "node_modules",
)


@dataclass(frozen=True)
class GuardMutation:
    """Single targeted regression injected into a security guard."""

    mutation_id: str
    relative_path: str
    target_snippet: str
    mutated_snippet: str
    description: str
    control_area: str


@dataclass(frozen=True)
class MutationOutcome:
    """Observed test outcome for one isolated mutant."""

    mutation_id: str
    status: str  # killed | survived | timeout | invalid_target
    return_code: int
    description: str


@dataclass(frozen=True)
class MutationAuditReport:
    """Aggregate result of a surgical guard mutation audit."""

    total: int
    killed: int
    survived: int
    errors: int
    outcomes: tuple[MutationOutcome, ...]
    findings: tuple[Finding, ...]

    @property
    def passed(self) -> bool:
        return self.survived == 0 and self.errors == 0 and self.killed == self.total


def default_ssrf_guard_mutations() -> tuple[GuardMutation, ...]:
    """Default surgical mutation catalog targeting `python/ssrf_url_guard.py`."""
    return (
        GuardMutation(
            mutation_id="mut-allow-http-scheme",
            relative_path="python/ssrf_url_guard.py",
            target_snippet='if scheme != ALLOWED_SCHEME:\n        raise URLValidationError("scheme_not_https", "Only https:// URLs are permitted.")',
            mutated_snippet='if scheme not in {ALLOWED_SCHEME, "http"}:\n        raise URLValidationError("scheme_not_https", "Only https:// URLs are permitted.")',
            description="Weaken HTTPS-only invariant to allow plaintext HTTP",
            control_area="transport_scheme",
        ),
        GuardMutation(
            mutation_id="mut-allow-cgnat-range",
            relative_path="python/ssrf_url_guard.py",
            target_snippet='        if ip in CGNAT_IPV4_NETWORK:\n            raise URLValidationError("blocked_cgnat", "RFC 6598 CGNAT IPv4 addresses are blocked.")',
            mutated_snippet="        if ip in CGNAT_IPV4_NETWORK:\n            return ip",
            description="Bypass RFC 6598 CGNAT (100.64.0.0/10) SSRF block",
            control_area="ssrf_cgnat",
        ),
        GuardMutation(
            mutation_id="mut-allow-ipv6-loopback",
            relative_path="python/ssrf_url_guard.py",
            target_snippet='    if ip.is_loopback:\n        raise URLValidationError("blocked_loopback", "Loopback IPv6 addresses are blocked.")',
            mutated_snippet="    if ip.is_loopback:\n        return ip",
            description="Allow IPv6 loopback ::1 bypass",
            control_area="ssrf_loopback",
        ),
        GuardMutation(
            mutation_id="mut-disable-bidi-format-check",
            relative_path="python/ssrf_url_guard.py",
            target_snippet='        if ch in BIDI_CHARS or unicodedata.category(ch) == "Cf":\n            raise URLValidationError("bidi_char", "Unicode BiDi/format control characters are forbidden.")',
            mutated_snippet='        if False and ch in BIDI_CHARS:\n            raise URLValidationError("bidi_char", "Unicode BiDi/format control characters are forbidden.")',
            description="Disable Unicode BiDi and format-control character rejection",
            control_area="unicode_bidi",
        ),
        GuardMutation(
            mutation_id="mut-allow-non443-port",
            relative_path="python/ssrf_url_guard.py",
            target_snippet='if port_num != ALLOWED_PORT:\n        raise URLValidationError("port_not_443", "Only port 443 is permitted.")',
            mutated_snippet='if port_num < 0:\n        raise URLValidationError("port_not_443", "Only port 443 is permitted.")',
            description="Disable strict port 443 egress restriction",
            control_area="port_pinning",
        ),
        GuardMutation(
            mutation_id="mut-disable-traversal-check",
            relative_path="python/ssrf_url_guard.py",
            target_snippet='        if any(seg in {".", ".."} for seg in segments):\n            raise URLValidationError("path_traversal", "Dot-segment path traversal is forbidden.")',
            mutated_snippet='        if False and segments:\n            raise URLValidationError("path_traversal", "Dot-segment path traversal is forbidden.")',
            description="Disable dot-segment path traversal check",
            control_area="path_traversal",
        ),
        GuardMutation(
            mutation_id="mut-disable-host-header-binding",
            relative_path="python/ssrf_url_guard.py",
            target_snippet='        if normalized_host_header != validated.host:\n            raise URLValidationError(\n                "host_header_mismatch",\n                "HTTP Host header must match the validated URL host.",\n            )',
            mutated_snippet='        if False and normalized_host_header != validated.host:\n            raise URLValidationError(\n                "host_header_mismatch",\n                "HTTP Host header must match the validated URL host.",\n            )',
            description="Disable HTTP Host header binding against validated URL host",
            control_area="egress_host_binding",
        ),
        GuardMutation(
            mutation_id="mut-disable-tls-sni-binding",
            relative_path="python/ssrf_url_guard.py",
            target_snippet='            if normalized_sni != validated.host:\n                raise URLValidationError(\n                    "tls_sni_mismatch",\n                    "TLS SNI ServerName must match the validated URL host.",\n                )',
            mutated_snippet='            if False and normalized_sni != validated.host:\n                raise URLValidationError(\n                    "tls_sni_mismatch",\n                    "TLS SNI ServerName must match the validated URL host.",\n                )',
            description="Disable TLS SNI ServerName binding against validated URL host",
            control_area="egress_sni_binding",
        ),
    )


async def _run_unittest_isolated(
    work_dir: Path, test_target: str, timeout_seconds: float
) -> tuple[int, str]:
    argv = [sys.executable, "-m", "unittest", test_target]
    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(work_dir),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(), timeout=timeout_seconds
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        return 124, "timeout"
    output = (stdout_bytes + b"\n" + stderr_bytes).decode("utf-8", errors="replace")
    return int(proc.returncode or 0), output


def run_single_mutation(
    repo_root: Path,
    mutation: GuardMutation,
    test_target: str,
    timeout_seconds: float = 30.0,
) -> MutationOutcome:
    """Apply one mutation inside an isolated temp directory and run unittest."""
    resolved_root = repo_root.resolve()
    with tempfile.TemporaryDirectory(prefix="asb-mutant-") as tmp_dir_str:
        staged_root = Path(tmp_dir_str) / "workspace"
        shutil.copytree(resolved_root, staged_root, ignore=COPY_IGNORE)

        target_file = staged_root / Path(mutation.relative_path)
        if not target_file.is_file():
            return MutationOutcome(
                mutation_id=mutation.mutation_id,
                status="invalid_target",
                return_code=2,
                description=f"Target file not found: {mutation.relative_path}",
            )

        original_text = target_file.read_text(encoding="utf-8")
        occurrences = original_text.count(mutation.target_snippet)
        if occurrences != 1:
            return MutationOutcome(
                mutation_id=mutation.mutation_id,
                status="invalid_target",
                return_code=2,
                description=(
                    f"Target snippet expected exactly 1 match in {mutation.relative_path}, "
                    f"found {occurrences}."
                ),
            )

        mutated_text = original_text.replace(
            mutation.target_snippet, mutation.mutated_snippet, 1
        )
        target_file.write_text(mutated_text, encoding="utf-8")

        rc, _ = asyncio.run(
            _run_unittest_isolated(
                staged_root, test_target=test_target, timeout_seconds=timeout_seconds
            )
        )
        if rc == 124:
            return MutationOutcome(
                mutation_id=mutation.mutation_id,
                status="timeout",
                return_code=rc,
                description=mutation.description,
            )
        if rc != 0:
            return MutationOutcome(
                mutation_id=mutation.mutation_id,
                status="killed",
                return_code=rc,
                description=mutation.description,
            )
        return MutationOutcome(
            mutation_id=mutation.mutation_id,
            status="survived",
            return_code=rc,
            description=mutation.description,
        )


def run_guard_mutation_audit(
    repo_root: Path,
    test_target: str = "tests.test_baseline.TestSSRFURLGuard",
    mutations: Sequence[GuardMutation] | None = None,
    timeout_seconds: float = 30.0,
) -> MutationAuditReport:
    """Run all surgical guard mutations and report killed vs survived mutants."""
    active_mutations = (
        tuple(mutations) if mutations is not None else default_ssrf_guard_mutations()
    )
    outcomes: list[MutationOutcome] = []
    findings: list[Finding] = []
    killed = 0
    survived = 0
    errors = 0

    for idx, mutation in enumerate(active_mutations, start=1):
        outcome = run_single_mutation(
            repo_root=repo_root,
            mutation=mutation,
            test_target=test_target,
            timeout_seconds=timeout_seconds,
        )
        outcomes.append(outcome)
        if outcome.status == "killed":
            killed += 1
        elif outcome.status == "survived":
            survived += 1
            findings.append(
                Finding(
                    rule_id=f"mutant-survived-{mutation.control_area}",
                    severity="ERROR",
                    file=mutation.relative_path,
                    line=idx,
                    column=0,
                    message=f"Mutant {mutation.mutation_id} SURVIVED test suite: {mutation.description}",
                    evidence_sha256=sha256_text(mutation.mutation_id),
                )
            )
        else:
            errors += 1
            findings.append(
                Finding(
                    rule_id="mutant-audit-error",
                    severity="ERROR",
                    file=mutation.relative_path,
                    line=idx,
                    column=0,
                    message=f"Mutant {mutation.mutation_id} failed ({outcome.status}): {outcome.description}",
                    evidence_sha256=sha256_text(f"{mutation.mutation_id}:{outcome.status}"),
                )
            )

    return MutationAuditReport(
        total=len(active_mutations),
        killed=killed,
        survived=survived,
        errors=errors,
        outcomes=tuple(outcomes),
        findings=tuple(findings),
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Surgical security-guard mutation auditor (cross-platform unittest)."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root containing source and tests (default: current directory).",
    )
    parser.add_argument(
        "--test-target",
        default="tests.test_baseline.TestSSRFURLGuard",
        help="Dotted unittest module/class target run against each isolated mutant.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-mutant unittest timeout in seconds.",
    )
    parser.add_argument(
        "--receipt-out",
        type=Path,
        default=None,
        help="Optional tamper-evident receipt output path.",
    )
    parser.add_argument("--json", action="store_true", help="Emit receipt JSON to stdout.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    report = run_guard_mutation_audit(
        repo_root=args.repo_root,
        test_target=args.test_target,
        timeout_seconds=args.timeout,
    )
    receipt = build_receipt(
        suite="guard_mutation",
        target_label="python/ssrf_url_guard.py",
        ruleset_id="guard-mutation-ssrf.v1",
        ruleset_sha256=sha256_text(
            "|".join(m.mutation_id for m in default_ssrf_guard_mutations())
        ),
        adapter_mode="stdlib",
        files_scanned=1,
        cases_evaluated=report.total,
        rules_evaluated=report.total,
        findings=list(report.findings),
    )
    if args.receipt_out is not None:
        write_receipt(receipt, args.receipt_out)

    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(
            f"[guard_mutation] total={report.total} killed={report.killed} "
            f"survived={report.survived} errors={report.errors} "
            f"status={receipt['summary']['status']}"
        )
        for item in report.outcomes:
            print(f"  - {item.mutation_id}: {item.status} ({item.description})")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
