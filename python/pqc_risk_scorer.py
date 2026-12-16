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
import contextlib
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
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

TOOL_NAME = "adversarial-security-baseline"
COMPONENT_NAME = "pqc_risk_scorer"
TOOL_VERSION = "1.1.0"
RECEIPT_SCHEMA_VERSION = "pqc-risk-receipt.v2"
FORMULA_ID = "pqc-risk-formula.v2"

MAX_INPUT_BYTES = 10 * 1024 * 1024  # 10 MiB bounded read cap
MAX_CSV_ROWS = 50_000

WEIGHT_ALGORITHM = 0.35
WEIGHT_HNDL = 0.25
WEIGHT_DEADLINE = 0.20
WEIGHT_CVE = 0.20

DEFAULT_MIGRATION_LEAD_YEARS = 2.0
DEFAULT_CRQC_HORIZON_YEARS = 7.0

DEFAULT_COMPLIANCE_PROFILE = "nist_commercial"
SUPPORTED_COMPLIANCE_PROFILES = frozenset({"nist_commercial", "nsa_cnsa2"})
SUPPORTED_PRIMITIVE_ROLES = frozenset({"confidentiality", "authentication", "symmetric_hash"})

FLOOR_RULE_1_ID = "floor_rule_1_immediate_exploit_or_deprecated"
FLOOR_RULE_2_ID = "floor_rule_2_internet_facing_hndl"

NOTE_NON_CNSA2_CAT5 = "non_cnsa2_category5_parameter_set"
NOTE_DRAFT_PRE_FIPS = "draft_pre_fips_algorithm"
NOTE_GROVER_SCRUTINY = "grover_scrutiny_non_256bit_or_sha256"
NOTE_UNKNOWN_FALLBACK = "unrecognized_algorithm_conservative_fallback"

ALGORITHM_STATUS_SCORES: dict[str, float] = {
    "deprecated_immediate_risk": 100.0,
    "classical_migration_required": 75.0,
    "unknown": 50.0,
    "symmetric_grover_scrutiny": 25.0,
    "hybrid_ready": 25.0,
    "pqc_ready": 0.0,
    "symmetric_quantum_safe": 0.0,
}

ALGORITHM_STATUS_Q_FACTORS: dict[str, float] = {
    "deprecated_immediate_risk": 1.0,
    "classical_migration_required": 1.0,
    "unknown": 1.0,
    "symmetric_grover_scrutiny": 0.50,
    "hybrid_ready": 0.25,
    "pqc_ready": 0.0,
    "symmetric_quantum_safe": 0.0,
}

CNSA2_MILESTONE_SCORES: dict[str, float] = {
    "2027": 100.0,
    "2030": 75.0,
    "2033": 50.0,
    "2035": 15.0,
}

# Deprecated / broken primitives (immediate risk regardless of quantum horizon).
# Negative lookbehinds on DSA prevent collisions with ML-DSA, SLH-DSA, FN-DSA,
# ECDSA, and EdDSA.
_RE_DEPRECATED = re.compile(
    r"(?:"
    r"(?<![a-z0-9])deprecated_immediate_risk(?![a-z0-9])"
    r"|(?<![a-z0-9])rsa[-_\s]?(?:512|768|1024)(?![0-9])"
    r"|(?<![a-z0-9])sha[-_\s]?1(?![0-9])"
    r"|(?<![a-z0-9])(?:3des|triple[-_\s]?des|des[-_\s]?ede3)(?![a-z0-9])"
    r"|(?<![a-z0-9])des(?:[-_\s]?(?:cbc|ecb|cfb|ofb|56))?(?![a-z0-9])"
    r"|(?<![a-z0-9])ssl(?:v)?[-_\s]?[23](?:\.0)?(?![0-9])"
    r"|(?<![a-z0-9])tls(?:v)?[-_\s]?1\.[01](?![0-9])"
    r"|(?<![a-z0-9])md[245](?![0-9])"
    r"|(?<![a-z0-9])rc[24](?![0-9])"
    r"|(?<![a-z0-9])ssh[-_]dss(?![a-z0-9])"
    r"|(?<!ml[-_\s])(?<!slh[-_\s])(?<!fn[-_\s])(?<![a-z0-9])dsa(?:[-_\s]?(?:512|768|1024|2048|3072))?(?![a-z0-9])"
    r")",
    re.IGNORECASE,
)

# Draft / pre-FIPS PQC algorithms (never classified as finalized pqc_ready).
_RE_DRAFT_PQC = re.compile(
    r"(?:"
    r"(?:x25519|x448|secp256r1|secp384r1|secp521r1|p[-_]?256|p[-_]?384)[-_\s+/]?kyber(?:[-_\s]?(?:512|768|1024))?(?:[-_\s]?draft\d*)?"
    r"|(?<![a-z0-9])kyber(?:[-_\s]?(?:512|768|1024))?(?:[-_\s]?draft\d*)?(?![a-z0-9])"
    r"|(?<![a-z0-9])dilithium(?:[-_\s]?[235])?(?![a-z0-9])"
    r"|(?<![a-z0-9])fn[-_\s]?dsa(?:[-_\s]?(?:512|1024))?(?![a-z0-9])"
    r"|(?<![a-z0-9])falcon(?:[-_\s]?(?:512|1024))?(?![a-z0-9])"
    r"|(?<![a-z0-9])sphincs\+?(?:[-_\s]?[a-z0-9-]+)?(?![a-z0-9])"
    r"|(?<![a-z0-9])ml[-_\s]?kem[-_\s]?(?:512|768|1024)[-_\s]?draft\d*(?![a-z0-9])"
    r")",
    re.IGNORECASE,
)

# Explicit hybrid KEM/signature tokens only (NO bare word "hybrid" trap).
_RE_HYBRID_EXPLICIT = re.compile(
    r"(?:"
    r"(?<![a-z0-9])hybrid_ready(?![a-z0-9])"
    r"|(?:x25519|x448|secp256r1|secp384r1|secp521r1|p[-_]?256|p[-_]?384|p[-_]?521|ecdhe?|rsa(?:[-_]?(?:2048|3072|4096))?)[-_\s+/]?ml[-_\s]?kem(?:[-_\s]?(?:512|768|1024))?(?![a-z0-9])"
    r"|(?<![a-z0-9])ml[-_\s]?kem(?:[-_\s]?(?:512|768|1024))?[-_\s+/]+(?:x25519|x448|secp256r1|secp384r1|secp521r1|p[-_]?256|p[-_]?384|p[-_]?521|ecdhe?|rsa(?:[-_]?(?:2048|3072|4096))?)(?![a-z0-9])"
    r"|(?:ecdsa|ed25519|ed448|rsa(?:[-_]?(?:2048|3072|4096))?|p[-_]?256|p[-_]?384)[-_\s+/]+ml[-_\s]?dsa(?:[-_\s]?(?:44|65|87))?(?![a-z0-9])"
    r"|(?<![a-z0-9])ml[-_\s]?dsa(?:[-_\s]?(?:44|65|87))?[-_\s+/]+(?:ecdsa|ed25519|ed448|rsa(?:[-_]?(?:2048|3072|4096))?|p[-_]?256|p[-_]?384)(?![a-z0-9])"
    r")",
    re.IGNORECASE,
)

# CNSA 2.0 Category-5 hybrid KEM/signature pairing check.
_RE_CNSA2_CAT5_HYBRID_PQC = re.compile(
    r"(?:"
    r"ml[-_\s]?kem[-_\s]?1024(?![0-9])"
    r"|ml[-_\s]?dsa[-_\s]?87(?![0-9])"
    r"|slh[-_\s]?dsa(?:[-_\s]?(?:sha2|shake))?[-_\s]?256[sf]?(?![0-9])"
    r")",
    re.IGNORECASE,
)

# Finalized NIST FIPS 203 / 204 / 205 and SP 800-208 stateful hash-based PQC.
_RE_PQC_FINALIZED = re.compile(
    r"(?<![a-z0-9])("
    r"pqc_ready"
    r"|ml[-_\s]?kem(?:[-_\s]?(?:512|768|1024))?"
    r"|ml[-_\s]?dsa(?:[-_\s]?(?:44|65|87))?"
    r"|slh[-_\s]?dsa(?:[-_\s]?(?:sha2|shake))?(?:[-_\s]?(?:128|192|256)[sf]?)?"
    r"|fips[-_\s]?20[345]"
    r"|(?:hss[-_\s]?)?lms"
    r"|xmss(?:[-_\s]?mt)?"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# CNSA 2.0 approved asymmetric PQC primitives (strictly Category-5 / stateful hash-based).
_RE_CNSA2_CAT5_ASYMMETRIC = re.compile(
    r"(?<![a-z0-9])("
    r"ml[-_\s]?kem[-_\s]?1024"
    r"|ml[-_\s]?dsa[-_\s]?87"
    r"|slh[-_\s]?dsa(?:[-_\s]?(?:sha2|shake))?[-_\s]?256[sf]?"
    r"|(?:hss[-_\s]?)?lms"
    r"|xmss(?:[-_\s]?mt)?"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# Classical asymmetric / classical TLS descriptors.
_RE_CLASSICAL = re.compile(
    r"(?<![a-z0-9])("
    r"classical_migration_required"
    r"|rsa(?:[-_\s]?(?:2048|3072|4096|8192|pss|ssa|sign))?"
    r"|ecdsa|ecdhe|ecdh|eddsa|dhe|dh|x25519|ed25519|x448|ed448"
    r"|p[-_\s]?(?:256|384|521)"
    r"|secp(?:224|256|384|521)r1|secp256k1|prime256v1"
    r"|tls(?:v)?[-_\s]?1\.[23]"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# Symmetric / hash primitives under Grover / CNSA 2.0 scrutiny (checked before 256-bit+).
_RE_SYMMETRIC_GROVER_SCRUTINY = re.compile(
    r"(?<![a-z0-9])("
    r"aes[-_\s]?(?:128|192)(?:[-_\s]?(?:gcm|cbc|ctr|ccm|xts|ocb|siv))?"
    r"|sha(?:3)?[-_\s]?256"
    r"|aes(?![-_\s]?256(?![0-9]))"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# CNSA 2.0 / quantum-safe 256-bit+ symmetric & 384/512-bit hash primitives.
_RE_SYMMETRIC_CNSA2_SAFE = re.compile(
    r"(?<![a-z0-9])("
    r"aes[-_\s]?256(?:[-_\s]?(?:gcm|cbc|ctr|ccm|xts|ocb|siv))?"
    r"|sha(?:3)?[-_\s]?(?:384|512)"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# Commercial 256-bit symmetric ciphers (quantum-safe commercially, outside CNSA 2.0 AES-only suite).
_RE_SYMMETRIC_COMMERCIAL_256 = re.compile(
    r"(?<![a-z0-9])("
    r"chacha20(?:[-_\s]?poly1305)?"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# Primitive role inference regexes (ordered: KEX/KEM/TLS -> pure signing -> asymmetric conf -> symmetric/hash).
_RE_ROLE_CONFIDENTIALITY_KEX = re.compile(
    r"(?:"
    r"ml[-_\s]?kem|fips[-_\s]?203|kyber"
    r"|(?<![a-z0-9])(?:ecdhe|ecdh|dhe|dh|x25519|x448|tls(?:v)?(?:[-_\s]?1\.[0-3])?|ssl(?:v)?(?:[-_\s]?[23](?:\.0)?)?)(?![a-z0-9])"
    r")",
    re.IGNORECASE,
)

_RE_ROLE_AUTHENTICATION = re.compile(
    r"(?:"
    r"(?<![a-z0-9])(?:ecdsa|ed25519|ed448|eddsa|ml[-_\s]?dsa|fips[-_\s]?204|slh[-_\s]?dsa|fips[-_\s]?205|dilithium|fn[-_\s]?dsa|falcon|sphincs\+?|lms|hss[-_\s]?lms|xmss(?:[-_\s]?mt)?|rsa[-_\s]?(?:pss|ssa|sign)|ssh[-_]dss)(?![a-z0-9])"
    r"|(?<!ml[-_\s])(?<!slh[-_\s])(?<!fn[-_\s])(?<![a-z0-9])dsa(?:[-_\s]?(?:512|768|1024|2048|3072))?(?![a-z0-9])"
    r")",
    re.IGNORECASE,
)

_RE_ROLE_CONFIDENTIALITY_ASYM = re.compile(
    r"(?<![a-z0-9])("
    r"rsa|p[-_\s]?(?:256|384|521)|secp(?:224|256|384|521)r1|secp256k1|prime256v1"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

_RE_ROLE_SYMMETRIC_HASH = re.compile(
    r"(?<![a-z0-9])("
    r"aes(?:[-_\s]?(?:128|192|256))?|chacha20(?:[-_\s]?poly1305)?|sha(?:3)?(?:[-_\s]?(?:1|256|384|512))?|md[245]|3des|triple[-_\s]?des|des|rc[24]"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

_RE_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_RE_ISO_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_RE_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")


@dataclass(frozen=True)
class AlgorithmClassification:
    """Detailed deterministic algorithm classification under a compliance profile."""

    status: str
    exposure: float
    q_factor: float
    primitive_role: str
    compliance_profile: str
    notes: tuple[str, ...] = ()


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
    primitive_role: str | None = None
    compliance_profile: str = DEFAULT_COMPLIANCE_PROFILE
    migration_lead_years: float = DEFAULT_MIGRATION_LEAD_YEARS
    crqc_horizon_years: float = DEFAULT_CRQC_HORIZON_YEARS


@dataclass(frozen=True)
class PQCRiskResult:
    """Deterministic PQC risk score breakdown for a single asset."""

    asset_id: str
    algorithm: str
    algorithm_status: str
    primitive_role: str
    compliance_profile: str
    classification_notes: tuple[str, ...]
    algorithm_exposure: float
    q_factor: float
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
    sensitive: bool
    migration_lead_years: float
    crqc_horizon_years: float
    scanner_severity: str

    @property
    def pqc_risk_score(self) -> float:
        return self.score

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "algorithm": self.algorithm,
            "algorithm_status": self.algorithm_status,
            "primitive_role": self.primitive_role,
            "compliance_profile": self.compliance_profile,
            "classification_notes": list(self.classification_notes),
            "components": {
                "algorithm_exposure": self.algorithm_exposure,
                "q_factor": self.q_factor,
                "hndl_data_horizon": self.hndl_data_horizon,
                "migration_deadline": self.migration_deadline,
                "active_cve_escalator": self.active_cve_escalator,
            },
            "weighted_score": self.weighted_score,
            "pqc_risk_score": self.score,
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
                "sensitive": self.sensitive,
                "primitive_role": self.primitive_role,
                "compliance_profile": self.compliance_profile,
                "migration_lead_years": self.migration_lead_years,
                "crqc_horizon_years": self.crqc_horizon_years,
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


def _sanitize_terminal_text(value: str) -> str:
    """Strip ANSI escape sequences and C0/C1/BiDi control chars for safe table output."""
    cleaned = _RE_ANSI_ESCAPE.sub("", value)
    out_chars: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            continue
        if unicodedata.category(ch) in {"Cc", "Cf"}:
            continue
        out_chars.append(ch)
    return "".join(out_chars)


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


def _normalize_compliance_profile(value: Any) -> str:
    if value is None:
        return DEFAULT_COMPLIANCE_PROFILE
    if not isinstance(value, str):
        raise ValueError(
            f"compliance_profile must be a string, got {type(value).__name__}."
        )
    normalized = value.strip().lower()
    if not normalized:
        return DEFAULT_COMPLIANCE_PROFILE
    if normalized not in SUPPORTED_COMPLIANCE_PROFILES:
        raise ValueError(
            f"Unsupported compliance_profile {value!r}; expected one of "
            f"{', '.join(sorted(SUPPORTED_COMPLIANCE_PROFILES))}."
        )
    return normalized


def _normalize_primitive_role(value: Any, *, allow_none: bool = False) -> str | None:
    if value is None:
        if allow_none:
            return None
        raise ValueError(
            "primitive_role must be one of: confidentiality, authentication, symmetric_hash."
        )
    if not isinstance(value, str):
        raise ValueError(f"primitive_role must be a string, got {type(value).__name__}.")
    normalized = value.strip().lower()
    if not normalized:
        if allow_none:
            return None
        raise ValueError("primitive_role cannot be empty.")
    if normalized not in SUPPORTED_PRIMITIVE_ROLES:
        raise ValueError(
            f"Unsupported primitive_role {value!r}; expected one of "
            f"{', '.join(sorted(SUPPORTED_PRIMITIVE_ROLES))}."
        )
    return normalized


def infer_primitive_role(algorithm: str) -> str:
    """Infer cryptographic primitive role from an algorithm descriptor.

    Returns one of:
    - "confidentiality": KEX, KEM, RSA encryption/TLS, DH, X25519, ML-KEM
    - "authentication": pure digital signatures (ECDSA, Ed25519, DSA, ML-DSA,
      SLH-DSA, LMS, XMSS, RSA-PSS)
    - "symmetric_hash": symmetric ciphers and hashes (AES, ChaCha20, SHA, MD5,
      DES/3DES, RC4)
    """
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError("algorithm must be a non-empty string.")
    text = algorithm.strip()

    if _RE_ROLE_CONFIDENTIALITY_KEX.search(text):
        return "confidentiality"
    if _RE_ROLE_AUTHENTICATION.search(text):
        return "authentication"
    if _RE_ROLE_CONFIDENTIALITY_ASYM.search(text):
        return "confidentiality"
    if _RE_ROLE_SYMMETRIC_HASH.search(text):
        return "symmetric_hash"
    return "confidentiality"


def classify_algorithm_details(
    algorithm: str,
    *,
    compliance_profile: str = DEFAULT_COMPLIANCE_PROFILE,
) -> AlgorithmClassification:
    """Classify an algorithm descriptor with q_factor, primitive_role, and compliance notes.

    Precedence prevents substring traps and separates commercial NIST FIPS
    203/204/205 adoption from strict NSA CNSA 2.0 Category-5 requirements.
    Unrecognized non-empty descriptors never crash; they fall back conservatively
    to status="unknown" (alg_exposure=50.0, q_factor=1.0) with a provenance warning.
    """
    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError("algorithm must be a non-empty string.")
    text = algorithm.strip()
    profile = _normalize_compliance_profile(compliance_profile)
    role = infer_primitive_role(text)

    if _RE_DEPRECATED.search(text):
        status = "deprecated_immediate_risk"
        notes: tuple[str, ...] = ()
    elif _RE_DRAFT_PQC.search(text):
        if profile == "nsa_cnsa2":
            status = "classical_migration_required"
            notes = (NOTE_DRAFT_PRE_FIPS, NOTE_NON_CNSA2_CAT5)
        else:
            status = "hybrid_ready"
            notes = (NOTE_DRAFT_PRE_FIPS,)
    elif _RE_HYBRID_EXPLICIT.search(text):
        if profile == "nsa_cnsa2":
            if _RE_CNSA2_CAT5_HYBRID_PQC.search(text):
                status = "hybrid_ready"
                notes = ()
            else:
                status = "classical_migration_required"
                notes = (NOTE_NON_CNSA2_CAT5,)
        else:
            status = "hybrid_ready"
            notes = ()
    elif _RE_PQC_FINALIZED.search(text):
        # Detect composite hybrid strings written with separators (e.g. "X25519 + ML-KEM-768")
        if _RE_CLASSICAL.search(text):
            if profile == "nsa_cnsa2":
                if _RE_CNSA2_CAT5_HYBRID_PQC.search(text):
                    status = "hybrid_ready"
                    notes = ()
                else:
                    status = "classical_migration_required"
                    notes = (NOTE_NON_CNSA2_CAT5,)
            else:
                status = "hybrid_ready"
                notes = ()
        elif profile == "nsa_cnsa2":
            if _RE_CNSA2_CAT5_ASYMMETRIC.search(text):
                status = "pqc_ready"
                notes = ()
            else:
                status = "classical_migration_required"
                notes = (NOTE_NON_CNSA2_CAT5,)
        else:
            status = "pqc_ready"
            notes = ()
    elif _RE_CLASSICAL.search(text):
        status = "classical_migration_required"
        notes = ()
    elif _RE_SYMMETRIC_GROVER_SCRUTINY.search(text):
        if profile == "nsa_cnsa2":
            status = "classical_migration_required"
            notes = (NOTE_NON_CNSA2_CAT5,)
        else:
            status = "symmetric_grover_scrutiny"
            notes = (NOTE_GROVER_SCRUTINY,)
    elif _RE_SYMMETRIC_CNSA2_SAFE.search(text):
        status = "symmetric_quantum_safe"
        notes = ()
    elif _RE_SYMMETRIC_COMMERCIAL_256.search(text):
        if profile == "nsa_cnsa2":
            status = "classical_migration_required"
            notes = (NOTE_NON_CNSA2_CAT5,)
        else:
            status = "symmetric_quantum_safe"
            notes = ()
    else:
        status = "unknown"
        notes = (NOTE_UNKNOWN_FALLBACK,)

    return AlgorithmClassification(
        status=status,
        exposure=ALGORITHM_STATUS_SCORES[status],
        q_factor=ALGORITHM_STATUS_Q_FACTORS[status],
        primitive_role=role,
        compliance_profile=profile,
        notes=notes,
    )


def classify_algorithm(
    algorithm: str,
    *,
    compliance_profile: str = DEFAULT_COMPLIANCE_PROFILE,
) -> tuple[str, float]:
    """Classify an algorithm descriptor into (status, 0-100 exposure score)."""
    details = classify_algorithm_details(algorithm, compliance_profile=compliance_profile)
    return details.status, details.exposure


def compute_hndl_score(
    *,
    internet_facing: bool,
    data_retention_years: float,
    mosca_exposed: bool = False,
    sensitive: bool = True,
    primitive_role: str = "confidentiality",
    migration_lead_years: float = DEFAULT_MIGRATION_LEAD_YEARS,
    crqc_horizon_years: float = DEFAULT_CRQC_HORIZON_YEARS,
) -> float:
    """Compute Mosca X + Y > Z Harvest-Now-Decrypt-Later (HNDL) exposure (0-100).

    Public non-sensitive data (sensitive=False) and non-confidentiality
    primitives (such as pure digital signatures or hashes) have zero HNDL
    confidentiality risk and immediately return 0.0.
    """
    retention = _validate_finite_float(
        data_retention_years,
        field_name="data_retention_years",
        min_value=0.0,
    )
    lead_years = _validate_finite_float(
        migration_lead_years,
        field_name="migration_lead_years",
        min_value=0.0,
    )
    horizon_years = _validate_finite_float(
        crqc_horizon_years,
        field_name="crqc_horizon_years",
        min_value=0.0,
    )
    is_internet = _parse_bool(internet_facing, field_name="internet_facing")
    is_mosca = _parse_bool(mosca_exposed, field_name="mosca_exposed")
    is_sensitive = _parse_bool(sensitive, field_name="sensitive", default=True)
    role = _normalize_primitive_role(primitive_role, allow_none=False)

    if (not is_sensitive) or role != "confidentiality":
        return 0.0

    mosca_triggered = is_mosca or ((retention + lead_years) > horizon_years)
    if is_internet and mosca_triggered:
        return 100.0
    if retention >= 2.0:
        return 55.0
    return 0.0


def score_hndl_horizon(
    *,
    internet_facing: bool,
    data_retention_years: float,
    mosca_exposed: bool = False,
    sensitive: bool = True,
    primitive_role: str = "confidentiality",
    migration_lead_years: float = DEFAULT_MIGRATION_LEAD_YEARS,
    crqc_horizon_years: float = DEFAULT_CRQC_HORIZON_YEARS,
) -> float:
    """Backwards-compatible alias for compute_hndl_score()."""
    return compute_hndl_score(
        internet_facing=internet_facing,
        data_retention_years=data_retention_years,
        mosca_exposed=mosca_exposed,
        sensitive=sensitive,
        primitive_role=primitive_role,
        migration_lead_years=migration_lead_years,
        crqc_horizon_years=crqc_horizon_years,
    )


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


def score_asset(
    finding: AssetFinding,
    *,
    compliance_profile: str | None = None,
) -> PQCRiskResult:
    """Compute deterministic 0-100 PQC Risk Score and floor rules for one asset."""
    if not isinstance(finding.asset_id, str) or not finding.asset_id.strip():
        raise ValueError("asset_id must be a non-empty string.")
    asset_id = finding.asset_id.strip()

    effective_profile = _normalize_compliance_profile(
        compliance_profile if compliance_profile is not None else finding.compliance_profile
    )
    classification = classify_algorithm_details(
        finding.algorithm,
        compliance_profile=effective_profile,
    )
    role_override = _normalize_primitive_role(finding.primitive_role, allow_none=True)
    effective_role = role_override if role_override is not None else classification.primitive_role

    retention = _validate_finite_float(
        finding.data_retention_years,
        field_name="data_retention_years",
        min_value=0.0,
    )
    lead_years = _validate_finite_float(
        finding.migration_lead_years,
        field_name="migration_lead_years",
        min_value=0.0,
    )
    horizon_years = _validate_finite_float(
        finding.crqc_horizon_years,
        field_name="crqc_horizon_years",
        min_value=0.0,
    )
    internet_facing = _parse_bool(finding.internet_facing, field_name="internet_facing")
    mosca_exposed = _parse_bool(finding.mosca_exposed, field_name="mosca_exposed")
    sensitive = _parse_bool(finding.sensitive, field_name="sensitive", default=True)

    hndl_score = compute_hndl_score(
        internet_facing=internet_facing,
        data_retention_years=retention,
        mosca_exposed=mosca_exposed,
        sensitive=sensitive,
        primitive_role=effective_role,
        migration_lead_years=lead_years,
        crqc_horizon_years=horizon_years,
    )
    milestone, deadline_score = score_migration_deadline(finding.cnsa2_milestone)
    cve_score, cvss_val, epss_val, kev_val = score_active_cve(
        cvss_v4=finding.cvss_v4,
        epss=finding.epss,
        kev_listed=finding.kev_listed,
    )

    q_factor = classification.q_factor
    weighted = min(
        100.0,
        round(
            WEIGHT_ALGORITHM * classification.exposure
            + q_factor * (WEIGHT_HNDL * hndl_score + WEIGHT_DEADLINE * deadline_score)
            + WEIGHT_CVE * cve_score,
            2,
        ),
    )

    final_score = weighted
    triggered_floors: list[str] = []

    if kev_val or cvss_val >= 9.0 or classification.status == "deprecated_immediate_risk":
        final_score = max(final_score, 90.0)
        triggered_floors.append(FLOOR_RULE_1_ID)

    if (
        internet_facing
        and sensitive
        and effective_role == "confidentiality"
        and classification.status == "classical_migration_required"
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
        algorithm_status=classification.status,
        primitive_role=effective_role,
        compliance_profile=effective_profile,
        classification_notes=classification.notes,
        algorithm_exposure=classification.exposure,
        q_factor=q_factor,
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
        sensitive=sensitive,
        migration_lead_years=lead_years,
        crqc_horizon_years=horizon_years,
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
    primitive_role = _normalize_primitive_role(record.get("primitive_role"), allow_none=True)
    compliance_profile = _normalize_compliance_profile(record.get("compliance_profile"))
    migration_lead_years = _validate_finite_float(
        record.get("migration_lead_years"),
        field_name="migration_lead_years",
        min_value=0.0,
        allow_none=True,
        default=DEFAULT_MIGRATION_LEAD_YEARS,
    )
    crqc_horizon_years = _validate_finite_float(
        record.get("crqc_horizon_years"),
        field_name="crqc_horizon_years",
        min_value=0.0,
        allow_none=True,
        default=DEFAULT_CRQC_HORIZON_YEARS,
    )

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
        primitive_role=primitive_role,
        compliance_profile=compliance_profile,
        migration_lead_years=migration_lead_years,
        crqc_horizon_years=crqc_horizon_years,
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
    """Atomically write UTF-8 text (0o600) via same-directory temp file + os.replace."""
    if path.is_symlink():
        raise ValueError(f"Symlink output path is not allowed: {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"Symlink output path is not allowed: {path.name}")
    if path.exists():
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Output path must be a regular file: {path.name}")

    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=os.fspath(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(tmp_fd, 0o600)
        try:
            fh = os.fdopen(tmp_fd, "w", encoding="utf-8", newline="\n")
        except Exception:
            os.close(tmp_fd)
            raise
        with fh:
            fh.write(content)
            fh.flush()
            with contextlib.suppress(OSError):
                os.fsync(fh.fileno())
        if path.is_symlink():
            raise ValueError(f"Symlink output path is not allowed: {path.name}")
        os.replace(os.fspath(tmp_path), os.fspath(path))
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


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
        if len(rows) > MAX_CSV_ROWS:
            raise ValueError(f"JSON input exceeds maximum record limit ({MAX_CSV_ROWS}).")
        return [finding_from_mapping(row) for row in rows]

    if suffix == ".csv":
        text = raw_bytes.decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames is None:
            raise ValueError("CSV input file is missing a header row.")
        findings: list[AssetFinding] = []
        row_count = 0
        for row in reader:
            row_count += 1
            if row_count > MAX_CSV_ROWS:
                raise ValueError(f"CSV input exceeds maximum row limit ({MAX_CSV_ROWS}).")
            if not any((v or "").strip() for v in row.values()):
                continue
            findings.append(finding_from_mapping(dict(row)))
        return findings

    raise ValueError(f"Unsupported input format {suffix!r}; expected .json or .csv.")


def demo_findings() -> list[AssetFinding]:
    """Return the 4 canonical worked examples for the PQC Risk Formula."""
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
        AssetFinding(
            asset_id="asset-d-migrated-pqc-gateway",
            algorithm="ML-KEM-1024",
            internet_facing=True,
            data_retention_years=7.0,
            cnsa2_milestone="2027",
            cvss_v4=0.0,
            epss=0.0,
            kev_listed=False,
            scanner_severity="Informational",
        ),
    ]


def score_findings(
    findings: Iterable[AssetFinding],
    *,
    compliance_profile: str | None = None,
) -> list[PQCRiskResult]:
    """Score an iterable of AssetFinding objects deterministically."""
    return [score_asset(item, compliance_profile=compliance_profile) for item in findings]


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


def _recompute_result_row(row: dict[str, Any], index: int) -> tuple[PQCRiskResult | None, list[str]]:
    """Reconstruct AssetFinding from a receipt result row and verify every derived field."""
    row_errors: list[str] = []
    raw_inputs = row.get("inputs")
    if not isinstance(raw_inputs, dict):
        return None, [f"results[{index}] is missing required 'inputs' object for recomputation."]

    reconstructed_mapping: dict[str, Any] = {
        "asset_id": row.get("asset_id"),
        "algorithm": row.get("algorithm"),
        "internet_facing": raw_inputs.get("internet_facing"),
        "data_retention_years": raw_inputs.get("data_retention_years"),
        "cnsa2_milestone": raw_inputs.get("cnsa2_milestone"),
        "cvss_v4": raw_inputs.get("cvss_v4"),
        "epss": raw_inputs.get("epss"),
        "kev_listed": raw_inputs.get("kev_listed"),
        "mosca_exposed": raw_inputs.get("mosca_exposed"),
        "sensitive": raw_inputs.get("sensitive"),
        "primitive_role": raw_inputs.get("primitive_role"),
        "compliance_profile": raw_inputs.get("compliance_profile"),
        "migration_lead_years": raw_inputs.get("migration_lead_years"),
        "crqc_horizon_years": raw_inputs.get("crqc_horizon_years"),
        "scanner_severity": raw_inputs.get("scanner_severity", ""),
    }
    try:
        finding = finding_from_mapping(reconstructed_mapping)
        recomputed = score_asset(finding)
    except (TypeError, ValueError) as exc:
        return None, [f"results[{index}] failed deterministic recomputation: {exc}"]

    expected = recomputed.to_dict()
    asset_label = recomputed.asset_id

    for field_name in (
        "algorithm_status",
        "primitive_role",
        "compliance_profile",
        "classification_notes",
        "components",
        "weighted_score",
        "pqc_risk_score",
        "score",
        "severity",
        "triggered_floors",
    ):
        if row.get(field_name) != expected[field_name]:
            row_errors.append(
                f"Recomputation mismatch for {asset_label!r} field {field_name!r}: "
                f"claimed={row.get(field_name)!r}, expected={expected[field_name]!r}"
            )

    return recomputed, row_errors


def verify_receipt(receipt: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify structural integrity, SHA-256 digests, and full score recomputation."""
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

    expected_weights = {
        "algorithm_exposure": WEIGHT_ALGORITHM,
        "hndl_data_horizon": WEIGHT_HNDL,
        "migration_deadline": WEIGHT_DEADLINE,
        "active_cve_escalator": WEIGHT_CVE,
    }
    if receipt["formula_weights"] != expected_weights:
        errors.append("formula_weights do not match authoritative formula weights.")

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
        for idx, row in enumerate(results):
            if not isinstance(row, dict):
                errors.append(f"results[{idx}] must be a JSON object.")
                continue

            recomputed, row_errors = _recompute_result_row(row, idx)
            errors.extend(row_errors)
            if recomputed is not None:
                expected_counts[recomputed.severity] = (
                    expected_counts.get(recomputed.severity, 0) + 1
                )
                if recomputed.triggered_floors:
                    expected_floors += 1
                if recomputed.score > expected_max:
                    expected_max = recomputed.score

        if summary.get("assets_evaluated") != len(results):
            errors.append("summary.assets_evaluated does not match results count.")
        if summary.get("severity_counts") != expected_counts:
            errors.append("summary.severity_counts does not match recomputed results.")
        if summary.get("floors_triggered_count") != expected_floors:
            errors.append("summary.floors_triggered_count does not match recomputed results.")
        if summary.get("max_score") != round(expected_max, 2):
            errors.append("summary.max_score does not match recomputed results.")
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
    safe_hash = _sanitize_terminal_text(receipt_sha256)[:16]
    lines = [
        f"[pqc_risk_scorer] formula={FORMULA_ID} assets={len(results)} "
        f"receipt_sha256={safe_hash}...",
        "ASSET_ID                      ALGORITHM    STATUS                        Q_FAC  WEIGHTED  FINAL  SEVERITY  FLOORS",
    ]
    for item in results:
        safe_asset = _sanitize_terminal_text(item.asset_id)
        safe_alg = _sanitize_terminal_text(item.algorithm)
        safe_status = _sanitize_terminal_text(item.algorithm_status)
        safe_sev = _sanitize_terminal_text(item.severity)
        raw_floors = ",".join(item.triggered_floors) if item.triggered_floors else "-"
        safe_floors = _sanitize_terminal_text(raw_floors)
        lines.append(
            f"{safe_asset:<29} {safe_alg:<12} {safe_status:<29} "
            f"{item.q_factor:>5.2f}  {item.weighted_score:>8.2f}  {item.score:>5.2f}  "
            f"{safe_sev:<8}  {safe_floors}"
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
        help="Run the 4 canonical worked examples (Asset A, Asset B, Asset C, Asset D).",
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
        "--compliance-profile",
        choices=sorted(SUPPORTED_COMPLIANCE_PROFILES),
        default=None,
        help=(
            "Optional compliance profile override ('nist_commercial' or 'nsa_cnsa2'). "
            "Defaults to each record's profile (or 'nist_commercial')."
        ),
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

        results = score_findings(findings, compliance_profile=args.compliance_profile)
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
