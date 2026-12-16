#!/usr/bin/env python3
"""Zero-dependency CBOM-optional Post-Quantum Cryptography (PQC) Risk Scorer.

Copyright 2026 Patrick Larsen.
Licensed under the Apache License, Version 2.0 (see LICENSE).

Implements a deterministic, transparent 0-100 PQC migration prioritization
formula grounded in public standards:
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST IR 8547
- NSA / CISA CNSA 2.0 quantum-readiness milestones (2027 / 2030 / 2033 / 2035)
- Mosca's Theorem (X + Y > Z) Harvest-Now-Decrypt-Later (HNDL) horizon
- FIRST CVSS v4.0, FIRST EPSS, and CISA KEV active exploitability escalators
- OWASP CycloneDX CBOM (optional; accepts generic scanner CSV/JSON exports)

100% Python 3.10+ standard library; runs offline identically on Linux, macOS,
and Windows.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import hmac
import io
import json
import math
import os
import platform
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

TOOL_NAME = "adversarial-security-baseline"
COMPONENT_NAME = "pqc_risk_scorer"
TOOL_VERSION = "1.0.0"
RECEIPT_SCHEMA_VERSION = "pqc-risk-receipt.v1"
FORMULA_ID = "pqc-risk-formula.v1"

MAX_INPUT_BYTES = 10 * 1024 * 1024  # 10 MiB bounded read cap

WEIGHT_ALGORITHM = 0.35
WEIGHT_HNDL = 0.25
WEIGHT_DEADLINE = 0.20
WEIGHT_CVE = 0.20

FLOOR_RULE_1_ID = "floor_rule_1_immediate_exploit_or_deprecated"
FLOOR_RULE_2_ID = "floor_rule_2_internet_facing_hndl"

ALGORITHM_STATUS_SCORES: dict[str, float] = {
    "deprecated_immediate_risk": 100.0,
    "classical_migration_required": 75.0,
    "hybrid_ready": 25.0,
    "pqc_ready": 0.0,
}

CNSA2_MILESTONE_SCORES: dict[str, float] = {
    "2027": 100.0,
    "2030": 75.0,
    "2033": 50.0,
    "2035": 15.0,
}

_RE_DEPRECATED = re.compile(
    r"(?<![a-z0-9])("
    r"deprecated_immediate_risk"
    r"|rsa[-_\s]?1024"
    r"|sha[-_\s]?1(?![0-9])"
    r"|3des|triple[-_\s]?des|des[-_\s]?ede3"
    r"|tls(?:v)?[-_\s]?1\.0(?![0-9])"
    r"|tls(?:v)?[-_\s]?1\.1(?![0-9])"
    r"|md5(?![0-9])"
    r"|rc4(?![0-9])"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

_RE_HYBRID = re.compile(
    r"(?<![a-z0-9])("
    r"hybrid_ready"
    r"|x25519[-_\s+]?ml[-_\s]?kem(?:[-_\s]?(?:512|768|1024))?"
    r"|secp256r1[-_\s+]?ml[-_\s]?kem(?:[-_\s]?(?:512|768|1024))?"
    r"|secp384r1[-_\s+]?ml[-_\s]?kem(?:[-_\s]?(?:512|768|1024))?"
    r"|hybrid"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

_RE_PQC = re.compile(
    r"(?<![a-z0-9])("
    r"pqc_ready"
    r"|ml[-_\s]?kem(?:[-_\s]?(?:512|768|1024))?"
    r"|ml[-_\s]?dsa(?:[-_\s]?(?:44|65|87))?"
    r"|slh[-_\s]?dsa(?:[-_\s]?[a-z0-9-]+)?"
    r"|fips[-_\s]?20[345]"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

_RE_CLASSICAL = re.compile(
    r"(?<![a-z0-9])("
    r"classical_migration_required"
    r"|rsa[-_\s]?(?:2048|3072|4096)"
    r"|ecdsa|ecdhe|ecdh|dhe|dh|dsa|x25519|ed25519|x448|ed448"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

_RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_RE_ISO_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


@dataclass(frozen=True)
class AssetFinding:
    """Normalized CBOM-optional cryptographic asset or scanner finding."""

    asset_id: str
    algorithm: str
    internet_facing: bool
    data_retention_years: float
    cnsa2_milestone: str
    cvss_v4: float | None = None
    epss: float | None = None
    kev_listed: bool = False
    mosca_exposed: bool = False
    scanner_severity: str = ""
    sensitive: bool = True


@dataclass(frozen=True)
class PQCRiskResult:
    """Deterministic PQC risk score breakdown for a single asset."""

    asset_id: str
    algorithm: str
    algorithm_status: str
    algorithm_exposure: float
    hndl_data_horizon: float
    migration_deadline: float
    active_cve_escalator: float
    weighted_score: float
    score: float
    severity: str
    triggered_floors: tuple[str, ...]
    internet_facing: bool
    data_retention_years: float
    cnsa2_milestone: str
    cvss_v4: float
    epss: float
    kev_listed: bool
    mosca_exposed: bool
    scanner_severity: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "algorithm": self.algorithm,
            "algorithm_status": self.algorithm_status,
            "components": {
                "algorithm_exposure": self.algorithm_exposure,
                "hndl_data_horizon": self.hndl_data_horizon,
                "migration_deadline": self.migration_deadline,
                "active_cve_escalator": self.active_cve_escalator,
            },
            "weighted_score": self.weighted_score,
            "score": self.score,
            "severity": self.severity,
            "triggered_floors": list(self.triggered_floors),
            "inputs": {
                "internet_facing": self.internet_facing,
                "data_retention_years": self.data_retention_years,
                "cnsa2_milestone": self.cnsa2_milestone,
                "cvss_v4": self.cvss_v4,
                "epss": self.epss,
                "kev_listed": self.kev_listed,
                "mosca_exposed": self.mosca_exposed,
                "scanner_severity": self.scanner_severity,
            },
        }


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_json(payload: Any) -> str:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not allowed: {token!r}")


def _validate_finite_float(
    value: Any,
    *,
    field_name: str,
    min_value: float,
    max_value: float | None = None,
    allow_none: bool = False,
    default: float = 0.0,
) -> float:
    if value is None:
        if allow_none:
            return default
        raise ValueError(f"{field_name} is required and cannot be None.")
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be a finite number, not bool.")
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            if allow_none:
                return default
            raise ValueError(f"{field_name} cannot be empty.")
        try:
            numeric = float(stripped)
        except ValueError as exc:
            raise ValueError(f"{field_name} must be a valid number: {value!r}") from exc
    elif isinstance(value, (int, float)):
        numeric = float(value)
    else:
        raise ValueError(f"{field_name} must be a finite number, got {type(value).__name__}.")

    if not math.isfinite(numeric):
        raise ValueError(f"{field_name} must be finite (NaN/Inf rejected): {value!r}")
    if numeric < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}, got {numeric}.")
    if max_value is not None and numeric > max_value:
        raise ValueError(f"{field_name} must be <= {max_value}, got {numeric}.")
    return numeric


def _parse_bool(value: Any, *, field_name: str, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise ValueError(f"{field_name} must be boolean, got integer {value}.")
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized == "":
            return default
        if normalized in {"true", "1", "yes", "y"}:
            return True
        if normalized in {"false", "0", "no", "n"}:
            return False
        raise ValueError(f"{field_name} must be boolean (true/false/1/0/yes/no), got {value!r}.")
    raise ValueError(f"{field_name} must be boolean, got {type(value).__name__}.")


def _normalize_milestone(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        raise ValueError("cnsa2_milestone must be one of: 2027, 2030, 2033, 2035.")
    if isinstance(value, int):
        normalized = str(value)
    elif isinstance(value, str):
        normalized = value.strip()
    else:
        raise ValueError(f"cnsa2_milestone must be string or int, got {type(value).__name__}.")
    if normalized not in CNSA2_MILESTONE_SCORES:
        raise ValueError(
            f"Unsupported cnsa2_milestone {value!r}; expected one of "
            f"{', '.join(sorted(CNSA2_MILESTONE_SCORES))}."
        )
    return normalized


def classify_algorithm(algorithm: str) -> tuple[str, float]:
    """Classify an algorithm descriptor into status and 0-100 exposure score.

    Evaluation precedence prevents substring collisions (for example,
    `X25519MLKEM768` classifies as `hybrid_ready` rather than `X25519`, and
    `ML-DSA` / `SLH-DSA` classify as `pqc_ready` rather than classical `DSA`).
    """
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError("algorithm must be a non-empty string.")
    text = algorithm.strip()

    if _RE_DEPRECATED.search(text):
        status = "deprecated_immediate_risk"
    elif _RE_HYBRID.search(text):
        status = "hybrid_ready"
    elif _RE_PQC.search(text):
        status = "pqc_ready"
    elif _RE_CLASSICAL.search(text):
        status = "classical_migration_required"
    else:
        raise ValueError(f"Unrecognized algorithm descriptor: {algorithm!r}")
    return status, ALGORITHM_STATUS_SCORES[status]


def score_hndl_horizon(
    *,
    internet_facing: bool,
    data_retention_years: float,
    mosca_exposed: bool = False,
    sensitive: bool = True,
) -> float:
    """Compute Mosca X + Y > Z Harvest-Now-Decrypt-Later (HNDL) exposure (0-100)."""
    retention = _validate_finite_float(
        data_retention_years,
        field_name="data_retention_years",
        min_value=0.0,
    )
    is_internet = _parse_bool(internet_facing, field_name="internet_facing")
    is_mosca = _parse_bool(mosca_exposed, field_name="mosca_exposed")
    is_sensitive = _parse_bool(sensitive, field_name="sensitive", default=True)

    if is_mosca or (is_internet and retention > 5.0):
        return 100.0
    if (not is_sensitive) or retention < 2.0:
        return 15.0
    return 55.0


def score_migration_deadline(cnsa2_milestone: str | int) -> tuple[str, float]:
    """Map CISA/NSA CNSA 2.0 milestone year to deadline urgency score (0-100)."""
    milestone = _normalize_milestone(cnsa2_milestone)
    return milestone, CNSA2_MILESTONE_SCORES[milestone]


def score_active_cve(
    *,
    cvss_v4: float | None = None,
    epss: float | None = None,
    kev_listed: bool = False,
) -> tuple[float, float, float, bool]:
    """Compute active exploitability escalator from CVSS v4.0, FIRST EPSS, and CISA KEV."""
    cvss_val = _validate_finite_float(
        cvss_v4,
        field_name="cvss_v4",
        min_value=0.0,
        max_value=10.0,
        allow_none=True,
        default=0.0,
    )
    epss_val = _validate_finite_float(
        epss,
        field_name="epss",
        min_value=0.0,
        max_value=1.0,
        allow_none=True,
        default=0.0,
    )
    kev_val = _parse_bool(kev_listed, field_name="kev_listed")
    if kev_val:
        return 100.0, cvss_val, epss_val, kev_val
    return round(max(cvss_val * 10.0, epss_val * 100.0), 4), cvss_val, epss_val, kev_val


def severity_band(score: float) -> str:
    """Map final 0-100 score to severity band."""
    if score >= 90.0:
        return "CRITICAL"
    if score >= 70.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    return "LOW"


def score_asset(finding: AssetFinding) -> PQCRiskResult:
    """Compute deterministic 0-100 PQC Risk Score and floor rules for one asset."""
    if not isinstance(finding.asset_id, str) or not finding.asset_id.strip():
        raise ValueError("asset_id must be a non-empty string.")
    asset_id = finding.asset_id.strip()

    algorithm_status, alg_score = classify_algorithm(finding.algorithm)
    retention = _validate_finite_float(
        finding.data_retention_years,
        field_name="data_retention_years",
        min_value=0.0,
    )
    internet_facing = _parse_bool(finding.internet_facing, field_name="internet_facing")
    mosca_exposed = _parse_bool(finding.mosca_exposed, field_name="mosca_exposed")
    sensitive = _parse_bool(finding.sensitive, field_name="sensitive", default=True)

    hndl_score = score_hndl_horizon(
        internet_facing=internet_facing,
        data_retention_years=retention,
        mosca_exposed=mosca_exposed,
        sensitive=sensitive,
    )
    milestone, deadline_score = score_migration_deadline(finding.cnsa2_milestone)
    cve_score, cvss_val, epss_val, kev_val = score_active_cve(
        cvss_v4=finding.cvss_v4,
        epss=finding.epss,
        kev_listed=finding.kev_listed,
    )

    weighted = min(
        100.0,
        round(
            WEIGHT_ALGORITHM * alg_score
            + WEIGHT_HNDL * hndl_score
            + WEIGHT_DEADLINE * deadline_score
            + WEIGHT_CVE * cve_score,
            2,
        ),
    )

    final_score = weighted
    triggered_floors: list[str] = []

    if kev_val or cvss_val >= 9.0 or algorithm_status == "deprecated_immediate_risk":
        final_score = max(final_score, 90.0)
        triggered_floors.append(FLOOR_RULE_1_ID)

    if (
        internet_facing
        and algorithm_status == "classical_migration_required"
        and hndl_score == 100.0
        and milestone in {"2027", "2030"}
    ):
        final_score = max(final_score, 70.0)
        triggered_floors.append(FLOOR_RULE_2_ID)

    final_score = min(100.0, round(final_score, 2))
    scanner_sev = (finding.scanner_severity or "").strip()

    return PQCRiskResult(
        asset_id=asset_id,
        algorithm=finding.algorithm.strip(),
        algorithm_status=algorithm_status,
        algorithm_exposure=alg_score,
        hndl_data_horizon=hndl_score,
        migration_deadline=deadline_score,
        active_cve_escalator=cve_score,
        weighted_score=weighted,
        score=final_score,
        severity=severity_band(final_score),
        triggered_floors=tuple(triggered_floors),
        internet_facing=internet_facing,
        data_retention_years=retention,
        cnsa2_milestone=milestone,
        cvss_v4=cvss_val,
        epss=epss_val,
        kev_listed=kev_val,
        mosca_exposed=mosca_exposed,
        scanner_severity=scanner_sev,
    )


def finding_from_mapping(record: dict[str, Any]) -> AssetFinding:
    """Parse and strictly validate a raw dict (JSON object or CSV row)."""
    if not isinstance(record, dict):
        raise ValueError(f"Expected object/dict finding record, got {type(record).__name__}.")

    asset_id = record.get("asset_id")
    if not isinstance(asset_id, str) or not asset_id.strip():
        raise ValueError("Finding record requires non-empty string 'asset_id'.")

    algorithm = record.get("algorithm")
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError(f"Finding {asset_id!r} requires non-empty string 'algorithm'.")

    if "internet_facing" not in record or record["internet_facing"] in (None, ""):
        raise ValueError(f"Finding {asset_id!r} requires 'internet_facing'.")
    internet_facing = _parse_bool(record["internet_facing"], field_name="internet_facing")

    retention = _validate_finite_float(
        record.get("data_retention_years"),
        field_name="data_retention_years",
        min_value=0.0,
        allow_none=False,
    )

    milestone = _normalize_milestone(record.get("cnsa2_milestone"))

    cvss_v4 = _validate_finite_float(
        record.get("cvss_v4"),
        field_name="cvss_v4",
        min_value=0.0,
        max_value=10.0,
        allow_none=True,
        default=0.0,
    )
    epss = _validate_finite_float(
        record.get("epss"),
        field_name="epss",
        min_value=0.0,
        max_value=1.0,
        allow_none=True,
        default=0.0,
    )
    kev_listed = _parse_bool(record.get("kev_listed"), field_name="kev_listed", default=False)
    mosca_exposed = _parse_bool(
        record.get("mosca_exposed"), field_name="mosca_exposed", default=False
    )
    sensitive = _parse_bool(record.get("sensitive"), field_name="sensitive", default=True)

    raw_scanner_sev = record.get("scanner_severity", "")
    scanner_severity = "" if raw_scanner_sev is None else str(raw_scanner_sev).strip()

    return AssetFinding(
        asset_id=asset_id.strip(),
        algorithm=algorithm.strip(),
        internet_facing=internet_facing,
        data_retention_years=retention,
        cnsa2_milestone=milestone,
        cvss_v4=cvss_v4,
        epss=epss,
        kev_listed=kev_listed,
        mosca_exposed=mosca_exposed,
        scanner_severity=scanner_severity,
        sensitive=sensitive,
    )


def _read_regular_file_bounded(path: Path, *, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    """Safely read a regular non-symlink file with an explicit byte cap."""
    if path.is_symlink():
        raise ValueError(f"Symlink input path is not allowed: {path.name}")
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Input file not found: {path.name}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink input path is not allowed: {path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Input path must be a regular file: {path.name}")

    open_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW

    fd = os.open(os.fspath(path), open_flags)
    try:
        fh = os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise
    with fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Input file exceeds {max_bytes} byte safety limit: {path.name}")
    return data


def _write_regular_file_no_symlink(path: Path, content: str) -> None:
    """Safely write UTF-8 text to a non-symlink path."""
    if path.is_symlink():
        raise ValueError(f"Symlink output path is not allowed: {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"Symlink output path is not allowed: {path.name}")

    open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW

    fd = os.open(os.fspath(path), open_flags, 0o600)
    try:
        fh = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
    except Exception:
        os.close(fd)
        raise
    with fh:
        fh.write(content)


def load_findings_file(path: Path) -> list[AssetFinding]:
    """Load CBOM-optional scanner findings from a JSON or CSV file."""
    raw_bytes = _read_regular_file_bounded(path)
    suffix = path.suffix.lower()

    if suffix == ".json":
        text = raw_bytes.decode("utf-8")
        parsed = json.loads(text, parse_constant=_reject_json_constant)
        if isinstance(parsed, list):
            rows = parsed
        elif isinstance(parsed, dict):
            if isinstance(parsed.get("findings"), list):
                rows = parsed["findings"]
            elif isinstance(parsed.get("assets"), list):
                rows = parsed["assets"]
            else:
                raise ValueError("JSON input object must contain a 'findings' or 'assets' list.")
        else:
            raise ValueError("JSON input must be a list of findings or an object with 'findings'.")
        return [finding_from_mapping(row) for row in rows]

    if suffix == ".csv":
        text = raw_bytes.decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames is None:
            raise ValueError("CSV input file is missing a header row.")
        findings: list[AssetFinding] = []
        for row in reader:
            if not any((v or "").strip() for v in row.values()):
                continue
            findings.append(finding_from_mapping(dict(row)))
        return findings

    raise ValueError(f"Unsupported input format {suffix!r}; expected .json or .csv.")


def demo_findings() -> list[AssetFinding]:
    """Return the 3 canonical worked examples for the PQC Risk Formula."""
    return [
        AssetFinding(
            asset_id="asset-a-public-portal",
            algorithm="RSA-2048",
            internet_facing=True,
            data_retention_years=7.0,
            cnsa2_milestone="2030",
            cvss_v4=0.0,
            epss=0.0,
            kev_listed=False,
            scanner_severity="Informational",
        ),
        AssetFinding(
            asset_id="asset-b-internal-ci-cache",
            algorithm="RSA-2048",
            internet_facing=False,
            data_retention_years=0.25,
            cnsa2_milestone="2033",
            cvss_v4=0.0,
            epss=0.0,
            kev_listed=False,
            scanner_severity="Informational",
        ),
        AssetFinding(
            asset_id="asset-c-legacy-gateway",
            algorithm="RSA-1024",
            internet_facing=True,
            data_retention_years=7.0,
            cnsa2_milestone="2027",
            cvss_v4=9.1,
            epss=0.65,
            kev_listed=False,
            scanner_severity="Critical",
        ),
    ]


def score_findings(findings: Iterable[AssetFinding]) -> list[PQCRiskResult]:
    """Score an iterable of AssetFinding objects deterministically."""
    return [score_asset(item) for item in findings]


def build_receipt(
    results: Iterable[PQCRiskResult],
    *,
    source_label: str,
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Build a tamper-evident SHA-256 governance receipt for PQC risk results."""
    result_list = list(results)
    timestamp = generated_at_utc or datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    floors_triggered_count = 0
    max_score = 0.0
    for item in result_list:
        severity_counts[item.severity] = severity_counts.get(item.severity, 0) + 1
        if item.triggered_floors:
            floors_triggered_count += 1
        if item.score > max_score:
            max_score = item.score

    body: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "formula_id": FORMULA_ID,
        "formula_weights": {
            "algorithm_exposure": WEIGHT_ALGORITHM,
            "hndl_data_horizon": WEIGHT_HNDL,
            "migration_deadline": WEIGHT_DEADLINE,
            "active_cve_escalator": WEIGHT_CVE,
        },
        "generated_at_utc": timestamp,
        "tool": {
            "name": TOOL_NAME,
            "component": COMPONENT_NAME,
            "version": TOOL_VERSION,
            "python_version": platform.python_version(),
        },
        "source_label": source_label,
        "summary": {
            "assets_evaluated": len(result_list),
            "severity_counts": severity_counts,
            "max_score": round(max_score, 2),
            "floors_triggered_count": floors_triggered_count,
        },
        "results": [item.to_dict() for item in result_list],
    }

    canonical_payload_sha256 = _sha256_text(_canonical_json(body))
    receipt_sha256 = _sha256_text(
        f"{RECEIPT_SCHEMA_VERSION}:{canonical_payload_sha256}:{FORMULA_ID}"
    )

    receipt = dict(body)
    receipt["integrity"] = {
        "algorithm": "sha256",
        "canonical_payload_sha256": canonical_payload_sha256,
        "receipt_sha256": receipt_sha256,
    }
    return receipt


def verify_receipt(receipt: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify structural integrity and SHA-256 digests of a PQC risk receipt."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return False, ["Receipt must be a JSON object."]

    required_top = (
        "schema_version",
        "formula_id",
        "formula_weights",
        "generated_at_utc",
        "tool",
        "source_label",
        "summary",
        "results",
        "integrity",
    )
    for key in required_top:
        if key not in receipt:
            errors.append(f"Missing required top-level field: {key}")
    if errors:
        return False, errors

    if receipt["schema_version"] != RECEIPT_SCHEMA_VERSION:
        errors.append(f"Unsupported schema_version: {receipt['schema_version']!r}")
    if receipt["formula_id"] != FORMULA_ID:
        errors.append(f"Unsupported formula_id: {receipt['formula_id']!r}")
    if not _RE_ISO_UTC.match(str(receipt["generated_at_utc"])):
        errors.append("generated_at_utc must be ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ).")

    integrity = receipt["integrity"]
    if not isinstance(integrity, dict):
        return False, ["integrity must be a JSON object."]
    if integrity.get("algorithm") != "sha256":
        errors.append("integrity.algorithm must be 'sha256'.")

    claimed_payload_hash = str(integrity.get("canonical_payload_sha256", ""))
    claimed_receipt_hash = str(integrity.get("receipt_sha256", ""))
    if not _RE_HEX64.match(claimed_payload_hash) or not _RE_HEX64.match(claimed_receipt_hash):
        errors.append("Integrity digests must be 64-character lowercase hex strings.")
        return False, errors

    body_without_integrity = {k: v for k, v in receipt.items() if k != "integrity"}
    try:
        expected_payload_hash = _sha256_text(_canonical_json(body_without_integrity))
    except (TypeError, ValueError) as exc:
        return False, [f"Receipt body is not strict JSON-serializable: {exc}"]

    expected_receipt_hash = _sha256_text(
        f"{RECEIPT_SCHEMA_VERSION}:{expected_payload_hash}:{FORMULA_ID}"
    )

    if not hmac.compare_digest(claimed_payload_hash, expected_payload_hash):
        errors.append("Tamper detected: canonical_payload_sha256 mismatch.")
    if not hmac.compare_digest(claimed_receipt_hash, expected_receipt_hash):
        errors.append("Tamper detected: receipt_sha256 mismatch.")

    summary = receipt.get("summary")
    results = receipt.get("results")
    if isinstance(summary, dict) and isinstance(results, list):
        expected_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        expected_floors = 0
        expected_max = 0.0
        for row in results:
            if not isinstance(row, dict):
                errors.append("Every entry in results must be an object.")
                continue
            sev = str(row.get("severity", ""))
            if sev in expected_counts:
                expected_counts[sev] += 1
            else:
                errors.append(f"Invalid severity in results: {sev!r}")
            floors = row.get("triggered_floors", [])
            if isinstance(floors, list) and floors:
                expected_floors += 1
            row_score = row.get("score")
            if isinstance(row_score, (int, float)) and not isinstance(row_score, bool):
                if math.isfinite(row_score) and float(row_score) > expected_max:
                    expected_max = float(row_score)
        if summary.get("assets_evaluated") != len(results):
            errors.append("summary.assets_evaluated does not match results count.")
        if summary.get("severity_counts") != expected_counts:
            errors.append("summary.severity_counts does not match results.")
        if summary.get("floors_triggered_count") != expected_floors:
            errors.append("summary.floors_triggered_count does not match results.")
        if summary.get("max_score") != round(expected_max, 2):
            errors.append("summary.max_score does not match results.")
    else:
        errors.append("summary must be an object and results must be a list.")

    return len(errors) == 0, errors


def write_receipt(receipt: dict[str, Any], out_path: Path) -> None:
    """Persist a PQC risk receipt as canonical UTF-8 JSON with allow_nan=False."""
    rendered = json.dumps(
        receipt,
        indent=2,
        sort_keys=True,
        ensure_ascii=True,
        allow_nan=False,
    )
    _write_regular_file_no_symlink(out_path, rendered + "\n")


def read_and_verify_receipt(path: Path) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Read a receipt safely (no symlinks, bounded size, strict JSON) and verify it."""
    raw_bytes = _read_regular_file_bounded(path)
    parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
    ok, errors = verify_receipt(parsed)
    return ok, errors, parsed if isinstance(parsed, dict) else None


def _format_table(results: list[PQCRiskResult], receipt_sha256: str) -> str:
    lines = [
        f"[pqc_risk_scorer] formula={FORMULA_ID} assets={len(results)} "
        f"receipt_sha256={receipt_sha256[:16]}...",
        "ASSET_ID                     ALGORITHM   STATUS                        WEIGHTED  FINAL  SEVERITY  FLOORS",
    ]
    for item in results:
        floors = ",".join(item.triggered_floors) if item.triggered_floors else "-"
        lines.append(
            f"{item.asset_id:<28} {item.algorithm:<11} {item.algorithm_status:<29} "
            f"{item.weighted_score:>8.2f}  {item.score:>5.2f}  {item.severity:<8}  {floors}"
        )
    return "\n".join(lines)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Zero-dependency CBOM-optional PQC Risk Scorer (0-100) and "
            "SHA-256 governance receipt verifier."
        )
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--demo",
        action="store_true",
        help="Run the 3 canonical worked examples (Asset A, Asset B, Asset C).",
    )
    mode.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Path to CBOM-optional scanner findings (.json or .csv).",
    )
    mode.add_argument(
        "--verify-receipt",
        type=Path,
        default=None,
        help="Verify an existing PQC risk SHA-256 receipt JSON file.",
    )
    parser.add_argument(
        "--output-receipt",
        type=Path,
        default=None,
        help="Optional output path for tamper-evident SHA-256 JSON receipt.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full receipt JSON to stdout.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    try:
        if args.verify_receipt is not None:
            ok, errors, parsed = read_and_verify_receipt(args.verify_receipt)
            if ok and parsed is not None:
                print(
                    f"VERIFIED: {args.verify_receipt.name} "
                    f"({parsed['integrity']['receipt_sha256']})"
                )
                return 0
            for err in errors:
                print(f"VERIFICATION FAILED: {err}", file=sys.stderr)
            return 1

        if args.demo:
            findings = demo_findings()
            source_label = "demo"
        else:
            input_path: Path = args.input
            findings = load_findings_file(input_path)
            source_label = (
                input_path.name if input_path.is_absolute() else input_path.as_posix()
            )

        results = score_findings(findings)
        receipt = build_receipt(results, source_label=source_label)

        if args.output_receipt is not None:
            write_receipt(receipt, args.output_receipt)

        if args.json:
            print(
                json.dumps(
                    receipt,
                    indent=2,
                    sort_keys=True,
                    ensure_ascii=True,
                    allow_nan=False,
                )
            )
        else:
            print(_format_table(results, receipt["integrity"]["receipt_sha256"]))
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
