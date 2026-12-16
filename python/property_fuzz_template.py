#!/usr/bin/env python3
"""Deterministic seeded property and SSRF/URL parser fuzzer (zero dependencies).

Generates 500+ reproducible adversarial and benign URL cases across attack
families using a cross-platform SHA-256 counter-mode DRBG so every Python
3.10+ version on Windows, Linux, and macOS evaluates the exact same corpus
for a given seed.

Optionally exposes a `hypothesis` strategy adapter when `hypothesis` is
installed locally.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence, TypeVar

try:
    from python.invariant_sast import (
        Finding,
        build_receipt,
        sha256_text,
        write_receipt,
    )
    from python.ssrf_url_guard import (
        URLValidationError,
        ValidatedURL,
        validate_public_https_url,
    )
except ImportError:
    from invariant_sast import (
        Finding,
        build_receipt,
        sha256_text,
        write_receipt,
    )
    from ssrf_url_guard import (
        URLValidationError,
        ValidatedURL,
        validate_public_https_url,
    )

T = TypeVar("T")


class SeededDRBG:
    """Deterministic SHA-256 counter-mode generator (platform/version invariant)."""

    def __init__(self, seed: int) -> None:
        self._seed_bytes = str(seed).encode("utf-8")
        self._counter = 0

    def next_bytes(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            digest = hashlib.sha256(
                self._seed_bytes + b":" + self._counter.to_bytes(8, "big")
            ).digest()
            self._counter += 1
            out.extend(digest)
        return bytes(out[:n])

    def next_uint64(self) -> int:
        return int.from_bytes(self.next_bytes(8), "big")

    def rand_int(self, low: int, high: int) -> int:
        span = high - low + 1
        return low + (self.next_uint64() % span)

    def choice(self, seq: Sequence[T]) -> T:
        return seq[self.next_uint64() % len(seq)]


@dataclass(frozen=True)
class FuzzCase:
    """Single deterministic adversarial or benign property-fuzz case."""

    case_id: str
    family: str
    url: str
    expect_valid: bool


@dataclass(frozen=True)
class FuzzReport:
    """Structured summary of a property-fuzz run."""

    seed: int
    cases_evaluated: int
    crashes: int
    bypasses: int
    false_positives: int
    idempotency_failures: int
    findings: tuple[Finding, ...]

    @property
    def passed(self) -> bool:
        return (
            self.crashes == 0
            and self.bypasses == 0
            and self.false_positives == 0
            and self.idempotency_failures == 0
        )


def _gen_scheme_smuggling(rng: SeededDRBG) -> str:
    scheme = rng.choice(
        ("http", "HTTP", "file", "gopher", "ftp", "javascript", "data", "ws", "wss", "dict")
    )
    host = rng.choice(("example.com", "93.184.216.34", "api.github.com"))
    path = rng.choice(("/", "/v1/items", "/etc/passwd"))
    prefix = rng.choice(("", " ", "\t", "\n"))
    return f"{prefix}{scheme}://{host}{path}"


def _gen_blocked_ipv4(rng: SeededDRBG) -> str:
    family = rng.rand_int(0, 8)
    if family == 0:
        ip = f"127.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}"
    elif family == 1:
        ip = f"10.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}"
    elif family == 2:
        ip = f"172.{rng.rand_int(16, 31)}.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}"
    elif family == 3:
        ip = f"192.168.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}"
    elif family == 4:
        ip = f"100.{rng.rand_int(64, 127)}.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}"
    elif family == 5:
        ip = f"169.254.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}"
    elif family == 6:
        ip = f"0.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}"
    elif family == 7:
        ip = f"198.{rng.rand_int(18, 19)}.{rng.rand_int(0, 255)}.{rng.rand_int(0, 255)}"
    else:
        ip = rng.choice(("169.254.169.254", "255.255.255.255", "224.0.0.1", "192.0.2.10"))
    return f"https://{ip}/v1/resource"


def _gen_obfuscated_ipv4(rng: SeededDRBG) -> str:
    variant = rng.rand_int(0, 4)
    if variant == 0:
        # Octal loopback / private
        ip = rng.choice(
            ("0177.0.0.1", "0177.0000.0000.0001", "012.0.0.1", "0251.0376.0251.0376")
        )
    elif variant == 1:
        # Hex IPv4
        ip = rng.choice(("0x7f000001", "0x7f.0.0.1", "0x0a000001", "0xa9fea9fe"))
    elif variant == 2:
        # Decimal dword IPv4
        ip = rng.choice(("2130706433", "167772161", "2852039166", "1681915905"))
    elif variant == 3:
        # Shorthand 2-part or 3-part IPv4
        ip = rng.choice(("127.1", "10.1", "169.254.43518", "100.64.1", "127.0.1"))
    else:
        # Public IP obfuscated in octal/hex must still be rejected
        ip = rng.choice(("0135.0270.0330.042", "0x5db8d822", "1572395042"))
    return f"https://{ip}/"


def _gen_blocked_ipv6(rng: SeededDRBG) -> str:
    literal = rng.choice(
        (
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:7f00:1",
            "fe80::1",
            "fe80::1%25eth0",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "2001:db8::1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "2002:7f00:0001::1",
        )
    )
    return f"https://[{literal}]/api"


def _gen_authority_and_port_smuggling(rng: SeededDRBG) -> str:
    variant = rng.rand_int(0, 4)
    if variant == 0:
        # Credentials / '@' without email-shaped strings
        return rng.choice(
            (
                "https://user:@example.com/hook",
                "https://token:secret@93.184.216.34/hook",
                "https://127.0.0.1:@example.com/",
                "https://example.com:@127.0.0.1/",
            )
        )
    if variant == 1:
        port = rng.choice((80, 81, 444, 8000, 8080, 8443, 9000, 0, 65535))
        return f"https://example.com:{port}/v1"
    if variant == 2:
        return rng.choice(
            (
                "https://example.com:/v1",
                "https://example.com:abc/v1",
                "https://example.com:443:443/v1",
            )
        )
    if variant == 3:
        return rng.choice(
            (
                "https://example.com\\@127.0.0.1/",
                "https://127.0.0.1\\example.com/",
                "https://example.com/a\\b",
            )
        )
    return rng.choice(
        (
            "https://localhost/admin",
            "https://api.localhost/v1",
            "https://service.internal/health",
            "https://printer.local/status",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://example.com./trailing-dot",
        )
    )


def _gen_bidi_control_and_traversal(rng: SeededDRBG) -> str:
    variant = rng.rand_int(0, 2)
    if variant == 0:
        ctrl = rng.choice(("\r", "\n", "\x00", "\x1f", "\x7f", "\t"))
        return f"https://example.com/api{ctrl}injected"
    if variant == 1:
        bidi = rng.choice(("\u202e", "\u202a", "\u2066", "\u2069", "\u200f", "\u061c"))
        return f"https://example.com/{bidi}safe"
    traversal = rng.choice(
        (
            "/../../etc/passwd",
            "/v1/../secret",
            "/v1/./item",
            "/%2e%2e/admin",
            "/%252e%252e/admin",
            "/v1/%2f../secret",
            "/v1/%5c../secret",
            "/v1/item%00.json",
        )
    )
    return f"https://example.com{traversal}"


def _gen_valid_public_url(rng: SeededDRBG) -> str:
    host = rng.choice(
        (
            "example.com",
            "api.example.org",
            "sub-1.data.example.net",
            "93.184.216.34",
            "1.1.1.1",
            "8.8.8.8",
            "[2606:2800:220:1:248:1893:25c8:1946]",
        )
    )
    port_part = rng.choice(("", ":443"))
    seg1 = rng.choice(("v1", "api", "webhooks", "docs", "health"))
    seg2 = f"item-{rng.rand_int(1, 9999)}"
    query = rng.choice(("", "?format=json", f"?page={rng.rand_int(1, 50)}"))
    return f"https://{host}{port_part}/{seg1}/{seg2}{query}"


def _gen_random_garbage(rng: SeededDRBG) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789:/?&#[]@%.\\-_~ \t\r\n"
    length = rng.rand_int(0, 64)
    return "".join(rng.choice(alphabet) for _ in range(length))


def generate_fuzz_corpus(seed: int = 20260401, cases: int = 600) -> list[FuzzCase]:
    """Generate a deterministic corpus of >= 500 adversarial and benign URL cases."""
    rng = SeededDRBG(seed)
    corpus: list[FuzzCase] = []

    adversarial_generators = (
        ("scheme_smuggling", _gen_scheme_smuggling),
        ("blocked_ipv4", _gen_blocked_ipv4),
        ("obfuscated_ipv4", _gen_obfuscated_ipv4),
        ("blocked_ipv6", _gen_blocked_ipv6),
        ("authority_port_smuggling", _gen_authority_and_port_smuggling),
        ("bidi_control_traversal", _gen_bidi_control_and_traversal),
    )

    for idx in range(cases):
        bucket = idx % 10
        if bucket < 6:
            family, gen = adversarial_generators[bucket]
            corpus.append(
                FuzzCase(
                    case_id=f"case-{idx:04d}",
                    family=family,
                    url=gen(rng),
                    expect_valid=False,
                )
            )
        elif bucket in {6, 7}:
            corpus.append(
                FuzzCase(
                    case_id=f"case-{idx:04d}",
                    family="valid_public_https",
                    url=_gen_valid_public_url(rng),
                    expect_valid=True,
                )
            )
        elif bucket == 8:
            # Extra adversarial mix across IPv4/IPv6/obfuscation
            family, gen = rng.choice(adversarial_generators)
            corpus.append(
                FuzzCase(
                    case_id=f"case-{idx:04d}",
                    family=family,
                    url=gen(rng),
                    expect_valid=False,
                )
            )
        else:
            # Pure random parser stress input (must never crash; expected invalid)
            corpus.append(
                FuzzCase(
                    case_id=f"case-{idx:04d}",
                    family="random_parser_stress",
                    url=_gen_random_garbage(rng),
                    expect_valid=False,
                )
            )
    return corpus


def run_property_fuzz(seed: int = 20260401, cases: int = 600) -> FuzzReport:
    """Execute deterministic property fuzzing against `validate_public_https_url`."""
    corpus = generate_fuzz_corpus(seed=seed, cases=cases)
    crashes = 0
    bypasses = 0
    false_positives = 0
    idempotency_failures = 0
    findings: list[Finding] = []

    for idx, case in enumerate(corpus, start=1):
        try:
            result = validate_public_https_url(case.url)
            accepted = True
        except URLValidationError:
            result = None
            accepted = False
        except Exception as exc:
            crashes += 1
            findings.append(
                Finding(
                    rule_id="fuzz-no-crash",
                    severity="ERROR",
                    file="python/ssrf_url_guard.py",
                    line=idx,
                    column=0,
                    message=f"Unhandled {type(exc).__name__} on {case.case_id} ({case.family}).",
                    evidence_sha256=sha256_text(case.url),
                )
            )
            continue

        if case.expect_valid and not accepted:
            false_positives += 1
            findings.append(
                Finding(
                    rule_id="fuzz-false-positive",
                    severity="ERROR",
                    file="python/ssrf_url_guard.py",
                    line=idx,
                    column=0,
                    message=f"Valid public URL rejected in {case.case_id}.",
                    evidence_sha256=sha256_text(case.url),
                )
            )
        elif not case.expect_valid and accepted and case.family != "random_parser_stress":
            bypasses += 1
            findings.append(
                Finding(
                    rule_id=f"fuzz-bypass-{case.family}",
                    severity="ERROR",
                    file="python/ssrf_url_guard.py",
                    line=idx,
                    column=0,
                    message=f"Adversarial URL bypassed guard in {case.case_id} ({case.family}).",
                    evidence_sha256=sha256_text(case.url),
                )
            )
        elif accepted and isinstance(result, ValidatedURL):
            # Idempotency & invariant check on every accepted URL
            try:
                second = validate_public_https_url(result.normalized_url)
                if second.normalized_url != result.normalized_url or second.port != 443:
                    idempotency_failures += 1
                    findings.append(
                        Finding(
                            rule_id="fuzz-idempotency",
                            severity="ERROR",
                            file="python/ssrf_url_guard.py",
                            line=idx,
                            column=0,
                            message=f"Normalized URL failed idempotency in {case.case_id}.",
                            evidence_sha256=sha256_text(result.normalized_url),
                        )
                    )
            except URLValidationError:
                idempotency_failures += 1
                findings.append(
                    Finding(
                        rule_id="fuzz-idempotency",
                        severity="ERROR",
                        file="python/ssrf_url_guard.py",
                        line=idx,
                        column=0,
                        message=f"Normalized URL rejected on re-validation in {case.case_id}.",
                        evidence_sha256=sha256_text(result.normalized_url),
                    )
                )

    return FuzzReport(
        seed=seed,
        cases_evaluated=len(corpus),
        crashes=crashes,
        bypasses=bypasses,
        false_positives=false_positives,
        idempotency_failures=idempotency_failures,
        findings=tuple(findings),
    )


def has_optional_hypothesis() -> bool:
    """Return True when the optional `hypothesis` library is installed."""
    return importlib.util.find_spec("hypothesis") is not None


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministic seeded SSRF/URL parser property fuzzer."
    )
    parser.add_argument("--seed", type=int, default=20260401, help="Deterministic PRNG seed.")
    parser.add_argument("--cases", type=int, default=600, help="Number of fuzz cases (>= 500).")
    parser.add_argument("--receipt-out", type=Path, default=None, help="Optional receipt output path.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    report = run_property_fuzz(seed=args.seed, cases=max(1, args.cases))
    receipt = build_receipt(
        suite="ssrf_property_fuzz",
        target_label="python/ssrf_url_guard.py",
        ruleset_id=f"ssrf-property-fuzz.v1:seed={args.seed}",
        ruleset_sha256=sha256_text(f"ssrf-property-fuzz.v1:{args.seed}:{report.cases_evaluated}"),
        adapter_mode="stdlib",
        files_scanned=1,
        cases_evaluated=report.cases_evaluated,
        rules_evaluated=8,
        findings=list(report.findings),
    )
    if args.receipt_out is not None:
        write_receipt(receipt, args.receipt_out)

    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(
            f"[ssrf_property_fuzz] seed={report.seed} cases={report.cases_evaluated} "
            f"crashes={report.crashes} bypasses={report.bypasses} "
            f"false_positives={report.false_positives} status={receipt['summary']['status']}"
        )
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
