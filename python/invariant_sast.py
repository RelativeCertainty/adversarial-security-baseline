#!/usr/bin/env python3
"""Zero-dependency AST + Regex Invariant SAST runner and SHA-256 Receipt Verifier.

Evaluates the baseline rules defined in `rules/security_invariants.v1.yaml`
using only the Python 3.10+ standard library, with an optional Semgrep CLI
adapter when `semgrep` is installed locally.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import datetime
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TOOL_NAME = "adversarial-security-baseline"
TOOL_VERSION = "1.0.0"
RECEIPT_SCHEMA_VERSION = "adversarial-receipt.v1"
DEFAULT_RULESET_ID = "security-invariants.v1"

RULE_IDS: tuple[str, ...] = (
    "inv-js-no-innerhtml",
    "inv-html-no-inline-event-handlers",
    "inv-py-no-raw-urlopen",
    "inv-py-no-unsafe-yaml-load",
    "inv-py-no-shell-true",
    "inv-py-no-eval-exec",
    "inv-py-no-unbounded-read",
    "inv-py-strict-json-no-nan",
)

PYTHON_EXTENSIONS = frozenset({".py"})
WEB_EXTENSIONS = frozenset(
    {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte"}
)
IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
    }
)

SAFE_YAML_LOADERS = frozenset(
    {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}
)
SUBPROCESS_CALL_NAMES = frozenset(
    {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
)

_RE_INNERHTML = re.compile(
    r"(?:\.(?:innerHTML|outerHTML)\s*=|\.\s*insertAdjacentHTML\s*\(|\bdocument\.write\s*\()"
)
_RE_INLINE_EVENT = re.compile(r"<[a-zA-Z][^>]*\s+on[a-zA-Z]{2,24}\s*=", re.IGNORECASE)
_RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_RE_ISO_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


@dataclass(frozen=True)
class Finding:
    """Normalized static analysis or adversarial check finding."""

    rule_id: str
    severity: str
    file: str
    line: int
    column: int
    message: str
    evidence_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "evidence_sha256": self.evidence_sha256,
        }


def sha256_text(text: str) -> str:
    """Return lowercase hex SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 digest of a file's bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_json(payload: Any) -> str:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _line_evidence_hash(source_lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(source_lines):
        snippet = source_lines[line_no - 1].strip()
    else:
        snippet = ""
    return sha256_text(snippet)


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


class _PythonInvariantVisitor(ast.NodeVisitor):
    """AST visitor enforcing Python security invariants without third-party tools."""

    def __init__(self, rel_path: str, source_lines: list[str]) -> None:
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        self._imported_urlopen_aliases: set[str] = set()
        self._imported_yaml_aliases: set[str] = {"yaml"}
        self._imported_json_aliases: set[str] = {"json"}
        self._imported_os_aliases: set[str] = {"os"}
        self._imported_subprocess_aliases: set[str] = {"subprocess"}

    def _add(self, rule_id: str, node: ast.AST, message: str) -> None:
        line = int(getattr(node, "lineno", 1))
        col = int(getattr(node, "col_offset", 0))
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity="ERROR",
                file=self.rel_path,
                line=max(1, line),
                column=max(0, col),
                message=message,
                evidence_sha256=_line_evidence_hash(self.source_lines, line),
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".", 1)[0]
            if alias.name == "yaml":
                self._imported_yaml_aliases.add(bound)
            elif alias.name == "json":
                self._imported_json_aliases.add(bound)
            elif alias.name == "os":
                self._imported_os_aliases.add(bound)
            elif alias.name == "subprocess":
                self._imported_subprocess_aliases.add(bound)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            if module in {"urllib.request", "urllib"} and alias.name == "urlopen":
                self._imported_urlopen_aliases.add(bound)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        dotted = _dotted_name(node.func)
        self._check_eval_exec(node, dotted)
        self._check_raw_urlopen(node, dotted)
        self._check_unsafe_yaml(node, dotted)
        self._check_shell_true(node, dotted)
        self._check_unbounded_read(node)
        self._check_strict_json_no_nan(node, dotted)
        self.generic_visit(node)

    def _check_eval_exec(self, node: ast.Call, dotted: str) -> None:
        if dotted in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self._add(
                "inv-py-no-eval-exec",
                node,
                f"Dynamic execution via {dotted}() is prohibited.",
            )

    def _check_raw_urlopen(self, node: ast.Call, dotted: str) -> None:
        if (
            dotted in {"urllib.request.urlopen", "request.urlopen", "urlopen"}
            or dotted in self._imported_urlopen_aliases
        ):
            self._add(
                "inv-py-no-raw-urlopen",
                node,
                "Raw urlopen() bypasses SSRF and egress validation controls.",
            )

    def _check_unsafe_yaml(self, node: ast.Call, dotted: str) -> None:
        parts = dotted.split(".")
        if len(parts) == 2 and parts[0] in self._imported_yaml_aliases:
            func_name = parts[1]
            if func_name == "unsafe_load":
                self._add(
                    "inv-py-no-unsafe-yaml-load",
                    node,
                    "yaml.unsafe_load() enables arbitrary object deserialization.",
                )
                return
            if func_name == "load":
                loader_is_safe = False
                for kw in node.keywords:
                    if kw.arg == "Loader":
                        loader_name = _dotted_name(kw.value).split(".")[-1]
                        if loader_name in SAFE_YAML_LOADERS:
                            loader_is_safe = True
                if not loader_is_safe:
                    self._add(
                        "inv-py-no-unsafe-yaml-load",
                        node,
                        "yaml.load() called without SafeLoader/CSafeLoader.",
                    )

    def _check_shell_true(self, node: ast.Call, dotted: str) -> None:
        parts = dotted.split(".")
        if len(parts) == 2 and parts[0] in self._imported_os_aliases:
            if parts[1] in {"system", "popen"}:
                self._add(
                    "inv-py-no-shell-true",
                    node,
                    f"{dotted}() invokes a system shell and risks command injection.",
                )
                return
        for kw in node.keywords:
            if (
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
            ):
                if (
                    len(parts) == 2
                    and parts[0] in self._imported_subprocess_aliases
                    and parts[1] in SUBPROCESS_CALL_NAMES
                ) or dotted in SUBPROCESS_CALL_NAMES:
                    self._add(
                        "inv-py-no-shell-true",
                        node,
                        f"{dotted}(..., shell=True) enables shell command injection.",
                    )

    def _check_unbounded_read(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Attribute) and node.func.attr == "read":
            has_limit_arg = len(node.args) >= 1 or any(
                kw.arg in {"size", "amt", "n", "max_bytes"} for kw in node.keywords
            )
            if not has_limit_arg:
                self._add(
                    "inv-py-no-unbounded-read",
                    node,
                    "Unbounded .read() without an explicit byte limit risks DoS.",
                )

    def _check_strict_json_no_nan(self, node: ast.Call, dotted: str) -> None:
        parts = dotted.split(".")
        if (
            len(parts) == 2
            and parts[0] in self._imported_json_aliases
            and parts[1] in {"dumps", "dump"}
        ):
            has_allow_nan_false = False
            for kw in node.keywords:
                if (
                    kw.arg == "allow_nan"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    has_allow_nan_false = True
            if not has_allow_nan_false:
                self._add(
                    "inv-py-strict-json-no-nan",
                    node,
                    f"{dotted}() must explicitly specify allow_nan=False.",
                )


def scan_python_source(source: str, rel_path: str) -> list[Finding]:
    """Scan Python source code with the stdlib AST invariant rules."""
    source_lines = source.splitlines()
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        line = int(exc.lineno or 1)
        col = int(exc.offset or 0)
        return [
            Finding(
                rule_id="inv-py-syntax-error",
                severity="ERROR",
                file=rel_path,
                line=max(1, line),
                column=max(0, col),
                message=f"Unable to parse Python source: {exc.msg}",
                evidence_sha256=_line_evidence_hash(source_lines, line),
            )
        ]
    visitor = _PythonInvariantVisitor(rel_path=rel_path, source_lines=source_lines)
    visitor.visit(tree)
    return visitor.findings


def scan_web_source(source: str, rel_path: str) -> list[Finding]:
    """Scan JS/TS/HTML source lines with deterministic regex invariants."""
    findings: list[Finding] = []
    for idx, line_text in enumerate(source.splitlines(), start=1):
        match_html = _RE_INNERHTML.search(line_text)
        if match_html:
            findings.append(
                Finding(
                    rule_id="inv-js-no-innerhtml",
                    severity="ERROR",
                    file=rel_path,
                    line=idx,
                    column=match_html.start(),
                    message="Direct DOM HTML sink (.innerHTML/.outerHTML/insertAdjacentHTML/document.write) detected.",
                    evidence_sha256=sha256_text(line_text.strip()),
                )
            )
        match_event = _RE_INLINE_EVENT.search(line_text)
        if match_event:
            findings.append(
                Finding(
                    rule_id="inv-html-no-inline-event-handlers",
                    severity="ERROR",
                    file=rel_path,
                    line=idx,
                    column=match_event.start(),
                    message="Inline HTML event handler attribute (on*=) detected.",
                    evidence_sha256=sha256_text(line_text.strip()),
                )
            )
    return findings


def _iter_scannable_files(target_root: Path) -> list[Path]:
    if target_root.is_file():
        return [target_root]
    matched: list[Path] = []
    for root, dirs, files in os.walk(target_root):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        root_path = Path(root)
        for filename in sorted(files):
            candidate = root_path / filename
            suffix = candidate.suffix.lower()
            if suffix in PYTHON_EXTENSIONS or suffix in WEB_EXTENSIONS:
                matched.append(candidate)
    return matched


def scan_directory_stdlib(target_root: Path) -> tuple[int, list[Finding]]:
    """Run zero-dependency stdlib AST + regex SAST over a file or directory."""
    resolved_root = target_root.resolve()
    base_dir = resolved_root.parent if resolved_root.is_file() else resolved_root
    files = _iter_scannable_files(resolved_root)
    findings: list[Finding] = []
    for file_path in files:
        rel_path = file_path.relative_to(base_dir).as_posix()
        text = file_path.read_text(encoding="utf-8", errors="replace")
        suffix = file_path.suffix.lower()
        if suffix in PYTHON_EXTENSIONS:
            findings.extend(scan_python_source(text, rel_path))
        elif suffix in WEB_EXTENSIONS:
            findings.extend(scan_web_source(text, rel_path))
    findings.sort(key=lambda item: (item.file, item.line, item.column, item.rule_id))
    return len(files), findings


async def _exec_process(
    argv: list[str], cwd: Path, timeout_seconds: float
) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(cwd),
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
        return 124, "", "process timed out"
    return (
        int(proc.returncode or 0),
        stdout_bytes.decode("utf-8", errors="replace"),
        stderr_bytes.decode("utf-8", errors="replace"),
    )


def run_optional_semgrep(
    target_root: Path, rules_path: Path, timeout_seconds: float = 120.0
) -> tuple[int, list[Finding]] | None:
    """Optional Semgrep adapter; returns None when `semgrep` is unavailable."""
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return None
    resolved_target = target_root.resolve()
    resolved_rules = rules_path.resolve()
    base_dir = resolved_target.parent if resolved_target.is_file() else resolved_target
    argv = [
        semgrep_bin,
        "--config",
        str(resolved_rules),
        "--json",
        "--quiet",
        "--no-git-ignore",
        str(resolved_target),
    ]
    returncode, stdout_text, _ = asyncio.run(
        _exec_process(argv, cwd=base_dir, timeout_seconds=timeout_seconds)
    )
    if returncode not in {0, 1} or not stdout_text.strip():
        return None
    parsed = json.loads(stdout_text)
    raw_results = parsed.get("results", [])
    scanned_paths = parsed.get("paths", {}).get("scanned", [])
    findings: list[Finding] = []
    for item in raw_results:
        raw_path = Path(item.get("path", "unknown"))
        try:
            rel_path = raw_path.resolve().relative_to(base_dir).as_posix()
        except ValueError:
            rel_path = raw_path.name
        extra = item.get("extra", {})
        start = item.get("start", {})
        rule_id = str(item.get("check_id", "semgrep-rule")).split(".")[-1]
        severity = str(extra.get("severity", "ERROR")).upper()
        if severity not in {"ERROR", "WARNING", "INFO"}:
            severity = "ERROR"
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                file=rel_path,
                line=max(1, int(start.get("line", 1))),
                column=max(0, int(start.get("col", 0))),
                message=str(extra.get("message", "Semgrep rule matched."))[:512],
                evidence_sha256=sha256_text(str(extra.get("lines", "")).strip()),
            )
        )
    findings.sort(key=lambda item: (item.file, item.line, item.column, item.rule_id))
    return len(scanned_paths), findings


def build_receipt(
    *,
    suite: str,
    target_label: str,
    ruleset_id: str,
    ruleset_sha256: str,
    adapter_mode: str,
    files_scanned: int,
    cases_evaluated: int,
    rules_evaluated: int,
    findings: list[Finding],
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Construct a tamper-evident SHA-256 governance receipt."""
    timestamp = generated_at_utc or datetime.datetime.now(
        datetime.timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    blocking = sum(1 for item in findings if item.severity == "ERROR")
    status = "pass" if blocking == 0 else "fail"
    serialized_findings = [item.to_dict() for item in findings]

    receipt_seed = f"{suite}:{target_label}:{ruleset_sha256}:{timestamp}:{len(findings)}"
    receipt_id = f"asb-{sha256_text(receipt_seed)[:16]}"

    body: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "receipt_id": receipt_id,
        "generated_at_utc": timestamp,
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "suite": suite,
        "target_root": target_label,
        "ruleset_id": ruleset_id,
        "ruleset_sha256": ruleset_sha256,
        "environment": {
            "os": platform.system().lower() or "unknown",
            "python_version": platform.python_version(),
            "adapter_mode": adapter_mode,
        },
        "summary": {
            "files_scanned": files_scanned,
            "cases_evaluated": cases_evaluated,
            "rules_evaluated": rules_evaluated,
            "findings_total": len(serialized_findings),
            "blocking_findings": blocking,
            "status": status,
        },
        "findings": serialized_findings,
    }
    canonical_payload_sha256 = sha256_text(_canonical_json(body))
    receipt_sha256 = sha256_text(
        f"{RECEIPT_SCHEMA_VERSION}:{canonical_payload_sha256}:{ruleset_sha256}"
    )
    body["integrity"] = {
        "algorithm": "sha256",
        "canonical_payload_sha256": canonical_payload_sha256,
        "receipt_sha256": receipt_sha256,
    }
    return body


def verify_receipt(receipt: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify structure and cryptographic SHA-256 integrity of a governance receipt."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return False, ["Receipt root must be a JSON object."]

    required_keys = {
        "schema_version",
        "receipt_id",
        "generated_at_utc",
        "tool",
        "tool_version",
        "suite",
        "target_root",
        "ruleset_id",
        "ruleset_sha256",
        "environment",
        "summary",
        "findings",
        "integrity",
    }
    missing = sorted(required_keys - set(receipt.keys()))
    extra = sorted(set(receipt.keys()) - required_keys)
    if missing:
        errors.append(f"Missing required keys: {', '.join(missing)}")
    if extra:
        errors.append(f"Unexpected extra keys: {', '.join(extra)}")
    if errors:
        return False, errors

    if receipt["schema_version"] != RECEIPT_SCHEMA_VERSION:
        errors.append("Unsupported schema_version.")
    if not isinstance(receipt["generated_at_utc"], str) or not _RE_ISO_UTC.match(
        receipt["generated_at_utc"]
    ):
        errors.append("Invalid generated_at_utc ISO-8601 UTC timestamp.")
    if not isinstance(receipt["ruleset_sha256"], str) or not _RE_HEX64.match(
        receipt["ruleset_sha256"]
    ):
        errors.append("Invalid ruleset_sha256 hex digest.")

    integrity = receipt.get("integrity")
    if not isinstance(integrity, dict):
        return False, errors + ["integrity block must be an object."]

    if integrity.get("algorithm") != "sha256":
        errors.append("integrity.algorithm must be 'sha256'.")

    claimed_payload_hash = str(integrity.get("canonical_payload_sha256", ""))
    claimed_receipt_hash = str(integrity.get("receipt_sha256", ""))
    if not _RE_HEX64.match(claimed_payload_hash) or not _RE_HEX64.match(
        claimed_receipt_hash
    ):
        errors.append("Integrity digests must be 64-character lowercase hex strings.")
        return False, errors

    body_without_integrity = {k: v for k, v in receipt.items() if k != "integrity"}
    expected_payload_hash = sha256_text(_canonical_json(body_without_integrity))
    expected_receipt_hash = sha256_text(
        f"{RECEIPT_SCHEMA_VERSION}:{expected_payload_hash}:{receipt['ruleset_sha256']}"
    )

    if not hmac.compare_digest(claimed_payload_hash, expected_payload_hash):
        errors.append("Tamper detected: canonical_payload_sha256 mismatch.")
    if not hmac.compare_digest(claimed_receipt_hash, expected_receipt_hash):
        errors.append("Tamper detected: receipt_sha256 mismatch.")

    summary = receipt.get("summary", {})
    findings = receipt.get("findings", [])
    if isinstance(summary, dict) and isinstance(findings, list):
        blocking = sum(
            1
            for item in findings
            if isinstance(item, dict) and item.get("severity") == "ERROR"
        )
        expected_status = "pass" if blocking == 0 else "fail"
        if summary.get("findings_total") != len(findings):
            errors.append("summary.findings_total does not match findings count.")
        if summary.get("blocking_findings") != blocking:
            errors.append("summary.blocking_findings does not match ERROR count.")
        if summary.get("status") != expected_status:
            errors.append("summary.status inconsistent with blocking findings.")

    return len(errors) == 0, errors


def write_receipt(receipt: dict[str, Any], out_path: Path) -> None:
    """Persist a receipt as canonical UTF-8 JSON with allow_nan=False."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(
        receipt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False
    )
    out_path.write_text(rendered + "\n", encoding="utf-8")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-dependency AST + Regex Invariant SAST and SHA-256 Receipt Verifier."
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=Path("python"),
        help="File or directory to scan (default: python).",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=Path("rules/security_invariants.v1.yaml"),
        help="Path to Semgrep-compatible ruleset YAML for digest binding.",
    )
    parser.add_argument(
        "--adapter",
        choices=("stdlib", "auto", "semgrep"),
        default="stdlib",
        help="Execution adapter: stdlib (zero deps), auto (semgrep if present), or semgrep.",
    )
    parser.add_argument(
        "--receipt-out",
        type=Path,
        default=None,
        help="Optional output path for the tamper-evident SHA-256 receipt JSON.",
    )
    parser.add_argument(
        "--verify-receipt",
        type=Path,
        default=None,
        help="Verify an existing receipt JSON file and exit 0 (valid) or 1 (tampered/invalid).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit receipt JSON to stdout.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if args.verify_receipt is not None:
        raw = json.loads(args.verify_receipt.read_text(encoding="utf-8"))
        ok, errors = verify_receipt(raw)
        if ok:
            print(f"VERIFIED: {args.verify_receipt.name} ({raw['integrity']['receipt_sha256']})")
            return 0
        for err in errors:
            print(f"VERIFICATION FAILED: {err}", file=sys.stderr)
        return 1

    rules_digest = (
        sha256_file(args.rules)
        if args.rules.exists()
        else sha256_text(",".join(RULE_IDS))
    )

    adapter_mode = "stdlib"
    files_scanned = 0
    findings: list[Finding] = []

    if args.adapter in {"auto", "semgrep"}:
        semgrep_result = run_optional_semgrep(args.target, args.rules)
        if semgrep_result is not None:
            adapter_mode = "semgrep"
            files_scanned, findings = semgrep_result
        elif args.adapter == "semgrep":
            print(
                "ERROR: --adapter semgrep requested, but `semgrep` is not installed.",
                file=sys.stderr,
            )
            return 2

    if adapter_mode == "stdlib":
        files_scanned, findings = scan_directory_stdlib(args.target)

    target_label = args.target.as_posix()
    if args.target.is_absolute():
        target_label = args.target.name or "target"

    receipt = build_receipt(
        suite="invariant_sast",
        target_label=target_label,
        ruleset_id=DEFAULT_RULESET_ID,
        ruleset_sha256=rules_digest,
        adapter_mode=adapter_mode,
        files_scanned=files_scanned,
        cases_evaluated=files_scanned,
        rules_evaluated=len(RULE_IDS),
        findings=findings,
    )

    if args.receipt_out is not None:
        write_receipt(receipt, args.receipt_out)

    if args.json:
        print(
            json.dumps(
                receipt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False
            )
        )
    else:
        summary = receipt["summary"]
        print(
            f"[invariant_sast] adapter={adapter_mode} files={summary['files_scanned']} "
            f"findings={summary['findings_total']} status={summary['status']} "
            f"receipt_sha256={receipt['integrity']['receipt_sha256'][:16]}..."
        )
        for item in findings:
            print(
                f"  - {item.severity} {item.rule_id} {item.file}:{item.line}:{item.column} {item.message}"
            )

    return 0 if receipt["summary"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
