"""Pure stdlib unittest suite for python/pqc_risk_scorer.py.

Copyright 2026 Patrick Larsen.
Licensed under the Apache License, Version 2.0 (see LICENSE).

Runs on vanilla Python 3.10+ on Linux, macOS, and Windows with zero
third-party dependencies:
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import copy
import io
import json
import math
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from python import pqc_risk_scorer

REPO_ROOT = Path(__file__).resolve().parent.parent


def _recompute_receipt_hashes(receipt: dict[str, object]) -> dict[str, object]:
    """Recompute SHA-256 integrity fields to simulate a hash-recomputing attacker."""
    forged = copy.deepcopy(receipt)
    body = {k: v for k, v in forged.items() if k != "integrity"}
    payload_sha = pqc_risk_scorer._sha256_text(pqc_risk_scorer._canonical_json(body))
    receipt_sha = pqc_risk_scorer._sha256_text(
        f"{pqc_risk_scorer.RECEIPT_SCHEMA_VERSION}:{payload_sha}:{pqc_risk_scorer.FORMULA_ID}"
    )
    forged["integrity"] = {
        "algorithm": "sha256",
        "canonical_payload_sha256": payload_sha,
        "receipt_sha256": receipt_sha,
    }
    return forged


class TestPQCRiskFormula(unittest.TestCase):
    """Verify exact quantum-gated 0-100 PQC Risk Formula, worked examples, and floor rules."""

    def test_demo_worked_examples(self) -> None:
        results = {
            r.asset_id: r
            for r in pqc_risk_scorer.score_findings(pqc_risk_scorer.demo_findings())
        }

        # Asset A: public portal RSA-2048 -> 66.25 lifted to 70.0 HIGH via Floor Rule 2
        asset_a = results["asset-a-public-portal"]
        self.assertEqual(asset_a.algorithm_status, "classical_migration_required")
        self.assertEqual(asset_a.primitive_role, "confidentiality")
        self.assertEqual(asset_a.algorithm_exposure, 75.0)
        self.assertEqual(asset_a.q_factor, 1.0)
        self.assertEqual(asset_a.hndl_data_horizon, 100.0)
        self.assertEqual(asset_a.migration_deadline, 75.0)
        self.assertEqual(asset_a.active_cve_escalator, 0.0)
        self.assertEqual(asset_a.weighted_score, 66.25)
        self.assertEqual(asset_a.score, 70.0)
        self.assertEqual(asset_a.pqc_risk_score, 70.0)
        self.assertEqual(asset_a.severity, "HIGH")
        self.assertEqual(
            asset_a.triggered_floors,
            (pqc_risk_scorer.FLOOR_RULE_2_ID,),
        )

        # Asset B: internal ephemeral RSA-2048 cache -> 36.25 LOW (ephemeral HNDL == 0.0)
        asset_b = results["asset-b-internal-ci-cache"]
        self.assertEqual(asset_b.algorithm_status, "classical_migration_required")
        self.assertEqual(asset_b.algorithm_exposure, 75.0)
        self.assertEqual(asset_b.q_factor, 1.0)
        self.assertEqual(asset_b.hndl_data_horizon, 0.0)
        self.assertEqual(asset_b.migration_deadline, 50.0)
        self.assertEqual(asset_b.active_cve_escalator, 0.0)
        self.assertEqual(asset_b.weighted_score, 36.25)
        self.assertEqual(asset_b.score, 36.25)
        self.assertEqual(asset_b.severity, "LOW")
        self.assertEqual(asset_b.triggered_floors, ())

        # Asset C: legacy RSA-1024 + CVSS 9.1 -> >= 90.0 CRITICAL via Floor Rule 1
        asset_c = results["asset-c-legacy-gateway"]
        self.assertEqual(asset_c.algorithm_status, "deprecated_immediate_risk")
        self.assertEqual(asset_c.algorithm_exposure, 100.0)
        self.assertEqual(asset_c.q_factor, 1.0)
        self.assertGreaterEqual(asset_c.score, 90.0)
        self.assertEqual(asset_c.severity, "CRITICAL")
        self.assertIn(pqc_risk_scorer.FLOOR_RULE_1_ID, asset_c.triggered_floors)

        # Asset D: already-migrated ML-KEM-1024 internet-facing (7yr, 2027, CVSS 0.0) -> 0.0 LOW
        asset_d = results["asset-d-migrated-pqc-gateway"]
        self.assertEqual(asset_d.algorithm_status, "pqc_ready")
        self.assertEqual(asset_d.algorithm_exposure, 0.0)
        self.assertEqual(asset_d.q_factor, 0.0)
        self.assertEqual(asset_d.weighted_score, 0.0)
        self.assertEqual(asset_d.score, 0.0)
        self.assertEqual(asset_d.severity, "LOW")
        self.assertEqual(asset_d.triggered_floors, ())

    def test_inversion_1_migrated_ml_kem_1024_scores_zero_low(self) -> None:
        """Migrated ML-KEM-1024 on internet-facing 7yr/2027 endpoint scores 0.0 LOW (never 45.0)."""
        for profile in ("nist_commercial", "nsa_cnsa2"):
            with self.subTest(compliance_profile=profile):
                res = pqc_risk_scorer.score_asset(
                    pqc_risk_scorer.AssetFinding(
                        asset_id="migrated-mlkem-1024",
                        algorithm="ML-KEM-1024",
                        internet_facing=True,
                        data_retention_years=7.0,
                        cnsa2_milestone="2027",
                        cvss_v4=0.0,
                        epss=0.0,
                        kev_listed=False,
                        compliance_profile=profile,
                    )
                )
                self.assertEqual(res.algorithm_status, "pqc_ready")
                self.assertEqual(res.q_factor, 0.0)
                self.assertEqual(res.weighted_score, 0.0)
                self.assertEqual(res.score, 0.0)
                self.assertEqual(res.severity, "LOW")
                self.assertEqual(res.triggered_floors, ())

    def test_inversion_2_public_non_sensitive_data_zero_hndl_no_floor2(self) -> None:
        """Public non-sensitive data (sensitive=False) has HNDL == 0.0 and never triggers Floor Rule 2."""
        for mosca_flag in (False, True):
            with self.subTest(mosca_exposed=mosca_flag):
                res = pqc_risk_scorer.score_asset(
                    pqc_risk_scorer.AssetFinding(
                        asset_id="public-marketing-cdn",
                        algorithm="RSA-2048",
                        internet_facing=True,
                        data_retention_years=10.0,
                        cnsa2_milestone="2030",
                        cvss_v4=0.0,
                        epss=0.0,
                        kev_listed=False,
                        mosca_exposed=mosca_flag,
                        sensitive=False,
                    )
                )
                self.assertEqual(res.hndl_data_horizon, 0.0)
                # 0.35*75 + 1.0*(0.25*0 + 0.20*75) = 26.25 + 15.0 = 41.25 MEDIUM
                self.assertEqual(res.weighted_score, 41.25)
                self.assertEqual(res.score, 41.25)
                self.assertEqual(res.severity, "MEDIUM")
                self.assertNotIn(pqc_risk_scorer.FLOOR_RULE_2_ID, res.triggered_floors)

    def test_inversion_3_pure_signing_key_zero_hndl_no_floor2(self) -> None:
        """Pure digital signature keys (ECDSA-P256 / authentication) have HNDL == 0.0 and no Floor Rule 2."""
        ecdsa_auto = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="jwt-signer-ecdsa",
                algorithm="ECDSA-P256",
                internet_facing=True,
                data_retention_years=10.0,
                cnsa2_milestone="2027",
                cvss_v4=0.0,
                epss=0.0,
                kev_listed=False,
                sensitive=True,
            )
        )
        self.assertEqual(ecdsa_auto.primitive_role, "authentication")
        self.assertEqual(ecdsa_auto.hndl_data_horizon, 0.0)
        # 0.35*75 + 1.0*(0.25*0 + 0.20*100) = 26.25 + 20.0 = 46.25 MEDIUM
        self.assertEqual(ecdsa_auto.weighted_score, 46.25)
        self.assertEqual(ecdsa_auto.score, 46.25)
        self.assertEqual(ecdsa_auto.severity, "MEDIUM")
        self.assertNotIn(pqc_risk_scorer.FLOOR_RULE_2_ID, ecdsa_auto.triggered_floors)

        # Caller override primitive_role="authentication" on RSA-2048 code-signing key
        rsa_signer = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="code-signer-rsa2048",
                algorithm="RSA-2048",
                internet_facing=True,
                data_retention_years=10.0,
                cnsa2_milestone="2027",
                cvss_v4=0.0,
                epss=0.0,
                kev_listed=False,
                sensitive=True,
                primitive_role="authentication",
            )
        )
        self.assertEqual(rsa_signer.primitive_role, "authentication")
        self.assertEqual(rsa_signer.hndl_data_horizon, 0.0)
        self.assertEqual(rsa_signer.score, 46.25)
        self.assertNotIn(pqc_risk_scorer.FLOOR_RULE_2_ID, rsa_signer.triggered_floors)

    def test_compliance_profile_nist_commercial_vs_nsa_cnsa2(self) -> None:
        """ML-KEM-768 passes nist_commercial (0.0 LOW) but fails nsa_cnsa2."""
        commercial = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="tls-mlkem-768",
                algorithm="ML-KEM-768",
                internet_facing=True,
                data_retention_years=7.0,
                cnsa2_milestone="2027",
                compliance_profile="nist_commercial",
            )
        )
        self.assertEqual(commercial.algorithm_status, "pqc_ready")
        self.assertEqual(commercial.q_factor, 0.0)
        self.assertEqual(commercial.score, 0.0)
        self.assertEqual(commercial.severity, "LOW")
        self.assertEqual(commercial.classification_notes, ())

        cnsa2 = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="tls-mlkem-768",
                algorithm="ML-KEM-768",
                internet_facing=True,
                data_retention_years=7.0,
                cnsa2_milestone="2027",
                compliance_profile="nsa_cnsa2",
            )
        )
        self.assertEqual(cnsa2.algorithm_status, "classical_migration_required")
        self.assertEqual(cnsa2.q_factor, 1.0)
        self.assertIn(pqc_risk_scorer.NOTE_NON_CNSA2_CAT5, cnsa2.classification_notes)
        self.assertGreaterEqual(cnsa2.score, 70.0)
        self.assertEqual(cnsa2.severity, "HIGH")

        # CNSA 2.0 hybrid pairing with ML-KEM-1024 -> hybrid_ready (q_factor=0.25)
        cnsa2_hybrid = pqc_risk_scorer.classify_algorithm_details(
            "SecP384r1MLKEM1024", compliance_profile="nsa_cnsa2"
        )
        self.assertEqual(cnsa2_hybrid.status, "hybrid_ready")
        self.assertEqual(cnsa2_hybrid.q_factor, 0.25)
        self.assertEqual(cnsa2_hybrid.notes, ())

        # Non-Cat5 hybrid under CNSA 2.0 -> classical_migration_required
        non_cnsa2_hybrid = pqc_risk_scorer.classify_algorithm_details(
            "X25519MLKEM768", compliance_profile="nsa_cnsa2"
        )
        self.assertEqual(non_cnsa2_hybrid.status, "classical_migration_required")
        self.assertIn(pqc_risk_scorer.NOTE_NON_CNSA2_CAT5, non_cnsa2_hybrid.notes)

        # Draft pre-FIPS algorithms NEVER classify as finalized pqc_ready
        for draft_alg in ("X25519Kyber768Draft00", "Kyber-1024", "Dilithium5", "FN-DSA-512"):
            with self.subTest(draft_algorithm=draft_alg):
                comm_d = pqc_risk_scorer.classify_algorithm_details(
                    draft_alg, compliance_profile="nist_commercial"
                )
                self.assertEqual(comm_d.status, "hybrid_ready")
                self.assertIn(pqc_risk_scorer.NOTE_DRAFT_PRE_FIPS, comm_d.notes)

                cnsa_d = pqc_risk_scorer.classify_algorithm_details(
                    draft_alg, compliance_profile="nsa_cnsa2"
                )
                self.assertEqual(cnsa_d.status, "classical_migration_required")
                self.assertIn(pqc_risk_scorer.NOTE_DRAFT_PRE_FIPS, cnsa_d.notes)
                self.assertIn(pqc_risk_scorer.NOTE_NON_CNSA2_CAT5, cnsa_d.notes)

        # CNSA 2.0 Category-5 approved primitives qualify at 0.0 exposure / 0.0 q_factor
        for cnsa_ok in ("ML-KEM-1024", "ML-DSA-87", "SLH-DSA-256", "SLH-DSA-SHA2-256s", "LMS", "XMSS"):
            with self.subTest(cnsa2_approved=cnsa_ok):
                d = pqc_risk_scorer.classify_algorithm_details(cnsa_ok, compliance_profile="nsa_cnsa2")
                self.assertEqual(d.status, "pqc_ready")
                self.assertEqual(d.exposure, 0.0)
                self.assertEqual(d.q_factor, 0.0)

        # Non-Category-5 primitives rejected under CNSA 2.0
        for cnsa_fail in ("ML-KEM-512", "ML-KEM-768", "ML-DSA-44", "ML-DSA-65", "SHA-256", "AES-128", "ChaCha20-Poly1305"):
            with self.subTest(cnsa2_rejected=cnsa_fail):
                d = pqc_risk_scorer.classify_algorithm_details(cnsa_fail, compliance_profile="nsa_cnsa2")
                self.assertEqual(d.status, "classical_migration_required")
                self.assertIn(pqc_risk_scorer.NOTE_NON_CNSA2_CAT5, d.notes)

    def test_floor_rule_1_lifts_below_90_to_critical(self) -> None:
        # Deprecated SHA-1 on internal ephemeral asset with CVSS 0.0
        deprecated_low_raw = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="legacy-sha1-signer",
                algorithm="SHA-1",
                internet_facing=False,
                data_retention_years=0.5,
                cnsa2_milestone="2035",
                cvss_v4=0.0,
                epss=0.0,
                kev_listed=False,
            )
        )
        # 0.35*100 + 1.0*(0.25*0 + 0.20*15) + 0.20*0 = 38.0 -> lifted to 90.0 CRITICAL
        self.assertEqual(deprecated_low_raw.weighted_score, 38.0)
        self.assertEqual(deprecated_low_raw.score, 90.0)
        self.assertEqual(deprecated_low_raw.severity, "CRITICAL")
        self.assertEqual(
            deprecated_low_raw.triggered_floors,
            (pqc_risk_scorer.FLOOR_RULE_1_ID,),
        )

        # KEV-listed active exploit on an otherwise PQC-ready service still lifts to CRITICAL
        kev_pqc = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="pqc-gateway-kev",
                algorithm="ML-KEM-1024",
                internet_facing=False,
                data_retention_years=1.0,
                cnsa2_milestone="2035",
                cvss_v4=7.5,
                epss=0.10,
                kev_listed=True,
            )
        )
        # 0.35*0 + 0.0*(...) + 0.20*100 = 20.0 -> lifted to 90.0 CRITICAL via Floor Rule 1
        self.assertEqual(kev_pqc.weighted_score, 20.0)
        self.assertEqual(kev_pqc.score, 90.0)
        self.assertEqual(kev_pqc.severity, "CRITICAL")
        self.assertIn(pqc_risk_scorer.FLOOR_RULE_1_ID, kev_pqc.triggered_floors)

        # CVSS >= 9.0 on classical internal asset
        high_cvss = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="internal-ecdsa-cvss9",
                algorithm="ECDSA",
                internet_facing=False,
                data_retention_years=1.0,
                cnsa2_milestone="2035",
                cvss_v4=9.0,
                epss=0.05,
                kev_listed=False,
            )
        )
        self.assertEqual(high_cvss.score, 90.0)
        self.assertEqual(high_cvss.severity, "CRITICAL")
        self.assertIn(pqc_risk_scorer.FLOOR_RULE_1_ID, high_cvss.triggered_floors)

    def test_hybrid_and_symmetric_quantum_safe_scoring(self) -> None:
        hybrid_res = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="edge-tls-hybrid",
                algorithm="X25519MLKEM768",
                internet_facing=True,
                data_retention_years=3.0,
                cnsa2_milestone="2033",
                cvss_v4=0.0,
                epss=0.0,
                kev_listed=False,
            )
        )
        # 0.35*25 + 0.25*(0.25*55 + 0.20*50) = 8.75 + 0.25*(13.75 + 10.0) = 14.69 LOW
        self.assertEqual(hybrid_res.algorithm_status, "hybrid_ready")
        self.assertEqual(hybrid_res.q_factor, 0.25)
        self.assertEqual(hybrid_res.weighted_score, 14.69)
        self.assertEqual(hybrid_res.score, 14.69)
        self.assertEqual(hybrid_res.severity, "LOW")
        self.assertEqual(hybrid_res.triggered_floors, ())

        # AES-256 and SHA-384 score 0.0 LOW under both compliance profiles
        for sym_alg in ("AES-256", "SHA-384", "SHA-512"):
            for profile in ("nist_commercial", "nsa_cnsa2"):
                with self.subTest(algorithm=sym_alg, profile=profile):
                    sym_res = pqc_risk_scorer.score_asset(
                        pqc_risk_scorer.AssetFinding(
                            asset_id=f"sym-{sym_alg.lower()}",
                            algorithm=sym_alg,
                            internet_facing=True,
                            data_retention_years=10.0,
                            cnsa2_milestone="2027",
                            compliance_profile=profile,
                        )
                    )
                    self.assertEqual(sym_res.algorithm_status, "symmetric_quantum_safe")
                    self.assertEqual(sym_res.q_factor, 0.0)
                    self.assertEqual(sym_res.score, 0.0)
                    self.assertEqual(sym_res.severity, "LOW")

        # AES-128 and SHA-256 receive q_factor=0.50 under nist_commercial
        for grover_alg in ("AES-128", "SHA-256"):
            with self.subTest(grover_algorithm=grover_alg):
                g_res = pqc_risk_scorer.score_asset(
                    pqc_risk_scorer.AssetFinding(
                        asset_id=f"grover-{grover_alg.lower()}",
                        algorithm=grover_alg,
                        internet_facing=True,
                        data_retention_years=7.0,
                        cnsa2_milestone="2027",
                        compliance_profile="nist_commercial",
                    )
                )
                self.assertEqual(g_res.algorithm_status, "symmetric_grover_scrutiny")
                self.assertEqual(g_res.q_factor, 0.50)
                self.assertEqual(g_res.primitive_role, "symmetric_hash")
                self.assertEqual(g_res.hndl_data_horizon, 0.0)
                # 0.35*25 + 0.50*(0.25*0 + 0.20*100) = 8.75 + 10.0 = 18.75 LOW
                self.assertEqual(g_res.score, 18.75)
                self.assertEqual(g_res.severity, "LOW")

    def test_algorithm_classifier_completeness_and_no_substring_traps(self) -> None:
        cases = [
            # Deprecated immediate risk (100.0)
            ("RSA-512", "deprecated_immediate_risk", 100.0, 1.0, "confidentiality"),
            ("RSA-768", "deprecated_immediate_risk", 100.0, 1.0, "confidentiality"),
            ("RSA-1024", "deprecated_immediate_risk", 100.0, 1.0, "confidentiality"),
            ("DSA", "deprecated_immediate_risk", 100.0, 1.0, "authentication"),
            ("DSA-1024", "deprecated_immediate_risk", 100.0, 1.0, "authentication"),
            ("SSLv3", "deprecated_immediate_risk", 100.0, 1.0, "confidentiality"),
            ("DES", "deprecated_immediate_risk", 100.0, 1.0, "symmetric_hash"),
            ("3DES", "deprecated_immediate_risk", 100.0, 1.0, "symmetric_hash"),
            ("RC4", "deprecated_immediate_risk", 100.0, 1.0, "symmetric_hash"),
            ("MD5", "deprecated_immediate_risk", 100.0, 1.0, "symmetric_hash"),
            ("SHA-1", "deprecated_immediate_risk", 100.0, 1.0, "symmetric_hash"),
            ("TLS 1.0", "deprecated_immediate_risk", 100.0, 1.0, "confidentiality"),
            ("TLS 1.1", "deprecated_immediate_risk", 100.0, 1.0, "confidentiality"),
            # Classical migration required (75.0) — including bare-word hybrid trap fix
            ("hybrid-cloud-rsa-2048", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("RSA", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("RSA-2048", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("RSA-3072", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("RSA-4096", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("TLSv1.2", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("P-256", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("P-384", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("secp256r1", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("ECDSA", "classical_migration_required", 75.0, 1.0, "authentication"),
            ("ECDSA-P256", "classical_migration_required", 75.0, 1.0, "authentication"),
            ("ECDHE", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("DH", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("X25519", "classical_migration_required", 75.0, 1.0, "confidentiality"),
            ("Ed25519", "classical_migration_required", 75.0, 1.0, "authentication"),
            (
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "classical_migration_required",
                75.0,
                1.0,
                "confidentiality",
            ),
            # Explicit hybrid KEMs (25.0, q_factor=0.25)
            ("X25519MLKEM768", "hybrid_ready", 25.0, 0.25, "confidentiality"),
            ("SecP256r1MLKEM768", "hybrid_ready", 25.0, 0.25, "confidentiality"),
            ("SecP384r1MLKEM1024", "hybrid_ready", 25.0, 0.25, "confidentiality"),
            # Finalized PQC (0.0, q_factor=0.0)
            ("ML-KEM", "pqc_ready", 0.0, 0.0, "confidentiality"),
            ("ML-KEM-1024", "pqc_ready", 0.0, 0.0, "confidentiality"),
            ("ML-DSA", "pqc_ready", 0.0, 0.0, "authentication"),
            ("ML-DSA-87", "pqc_ready", 0.0, 0.0, "authentication"),
            ("SLH-DSA", "pqc_ready", 0.0, 0.0, "authentication"),
            ("LMS", "pqc_ready", 0.0, 0.0, "authentication"),
            ("XMSS", "pqc_ready", 0.0, 0.0, "authentication"),
            ("FIPS-203", "pqc_ready", 0.0, 0.0, "confidentiality"),
            ("FIPS-204", "pqc_ready", 0.0, 0.0, "authentication"),
            ("FIPS-205", "pqc_ready", 0.0, 0.0, "authentication"),
            # Symmetric & hash
            ("AES-256", "symmetric_quantum_safe", 0.0, 0.0, "symmetric_hash"),
            ("ChaCha20-Poly1305", "symmetric_quantum_safe", 0.0, 0.0, "symmetric_hash"),
            ("SHA-384", "symmetric_quantum_safe", 0.0, 0.0, "symmetric_hash"),
            ("SHA-512", "symmetric_quantum_safe", 0.0, 0.0, "symmetric_hash"),
            ("AES-128", "symmetric_grover_scrutiny", 25.0, 0.50, "symmetric_hash"),
            ("SHA-256", "symmetric_grover_scrutiny", 25.0, 0.50, "symmetric_hash"),
            # Unknown fallback (never crashes!)
            ("unknown", "unknown", 50.0, 1.0, "confidentiality"),
            ("UNKNOWN-CIPHER-999", "unknown", 50.0, 1.0, "confidentiality"),
        ]
        for token, exp_status, exp_score, exp_q, exp_role in cases:
            with self.subTest(algorithm=token):
                details = pqc_risk_scorer.classify_algorithm_details(token)
                self.assertEqual(details.status, exp_status)
                self.assertEqual(details.exposure, exp_score)
                self.assertEqual(details.q_factor, exp_q)
                self.assertEqual(details.primitive_role, exp_role)
                status, score = pqc_risk_scorer.classify_algorithm(token)
                self.assertEqual((status, score), (exp_status, exp_score))

        # Verify unknown algorithm carries explicit provenance warning and scores safely
        unknown_res = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="mystery-endpoint",
                algorithm="unknown",
                internet_facing=True,
                data_retention_years=7.0,
                cnsa2_milestone="2030",
            )
        )
        self.assertEqual(unknown_res.algorithm_status, "unknown")
        self.assertEqual(unknown_res.algorithm_exposure, 50.0)
        self.assertEqual(unknown_res.q_factor, 1.0)
        self.assertIn(pqc_risk_scorer.NOTE_UNKNOWN_FALLBACK, unknown_res.classification_notes)
        # 0.35*50 + 1.0*(0.25*100 + 0.20*75) = 17.5 + 40.0 = 57.5 MEDIUM
        self.assertEqual(unknown_res.score, 57.5)
        self.assertEqual(unknown_res.severity, "MEDIUM")

    def test_mosca_inequality_hndl_milestones_and_epss_precedence(self) -> None:
        # Default Mosca: X + 2.0 > 7.0 -> triggers when X > 5.0
        self.assertEqual(
            pqc_risk_scorer.compute_hndl_score(
                internet_facing=True,
                data_retention_years=5.0,
            ),
            55.0,
        )
        self.assertEqual(
            pqc_risk_scorer.compute_hndl_score(
                internet_facing=True,
                data_retention_years=5.1,
            ),
            100.0,
        )
        # Custom Mosca parameters: X=3.0, Y=4.5, Z=7.0 -> 7.5 > 7.0 -> 100.0
        self.assertEqual(
            pqc_risk_scorer.compute_hndl_score(
                internet_facing=True,
                data_retention_years=3.0,
                migration_lead_years=4.5,
                crqc_horizon_years=7.0,
            ),
            100.0,
        )
        # Internal long retention -> 55.0
        self.assertEqual(
            pqc_risk_scorer.compute_hndl_score(
                internet_facing=False,
                data_retention_years=10.0,
                mosca_exposed=False,
            ),
            55.0,
        )
        # Ephemeral < 2.0 years -> 0.0
        self.assertEqual(
            pqc_risk_scorer.compute_hndl_score(
                internet_facing=True,
                data_retention_years=1.5,
            ),
            0.0,
        )
        # sensitive=False always -> 0.0
        self.assertEqual(
            pqc_risk_scorer.compute_hndl_score(
                internet_facing=True,
                data_retention_years=20.0,
                mosca_exposed=True,
                sensitive=False,
            ),
            0.0,
        )
        # authentication / symmetric_hash roles always -> 0.0
        for non_conf_role in ("authentication", "symmetric_hash"):
            self.assertEqual(
                pqc_risk_scorer.compute_hndl_score(
                    internet_facing=True,
                    data_retention_years=20.0,
                    mosca_exposed=True,
                    sensitive=True,
                    primitive_role=non_conf_role,
                ),
                0.0,
            )

        # CNSA 2.0 milestones
        self.assertEqual(pqc_risk_scorer.score_migration_deadline("2027"), ("2027", 100.0))
        self.assertEqual(pqc_risk_scorer.score_migration_deadline(2030), ("2030", 75.0))
        self.assertEqual(pqc_risk_scorer.score_migration_deadline("2033"), ("2033", 50.0))
        self.assertEqual(pqc_risk_scorer.score_migration_deadline("2035"), ("2035", 15.0))

        # Active CVE escalator: EPSS dominates CVSS when epss*100 > cvss*10
        cve_score, _, _, _ = pqc_risk_scorer.score_active_cve(
            cvss_v4=5.0,
            epss=0.82,
            kev_listed=False,
        )
        self.assertEqual(cve_score, 82.0)


class TestScannerIngestionAndValidation(unittest.TestCase):
    """Verify CSV/JSON CBOM-optional ingestion, operational hardening, and receipt recomputation."""

    def test_csv_ingestion_including_cvss_zero_informational_qid(self) -> None:
        csv_body = "\n".join(
            [
                "asset_id,algorithm,internet_facing,data_retention_years,cnsa2_milestone,cvss_v4,epss,kev_listed,scanner_severity",
                "portal-qid-38704,RSA-2048,true,7,2030,0.0,0.0,false,Informational",
                "ci-cache-01,RSA-2048,false,0.5,2033,0.0,,false,Informational",
                "edge-mlkem,SecP256r1MLKEM768,true,1.0,2035,0.0,0.0,false,Informational",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "scanner_export.csv"
            csv_path.write_text(csv_body + "\n", encoding="utf-8-sig")
            findings = pqc_risk_scorer.load_findings_file(csv_path)
            results = pqc_risk_scorer.score_findings(findings)

        self.assertEqual(len(results), 3)
        self.assertEqual(results[0].asset_id, "portal-qid-38704")
        self.assertEqual(results[0].score, 70.0)
        self.assertEqual(results[0].severity, "HIGH")
        self.assertEqual(results[0].scanner_severity, "Informational")
        self.assertEqual(results[1].score, 36.25)
        self.assertEqual(results[1].severity, "LOW")
        self.assertEqual(results[2].severity, "LOW")

    def test_csv_row_cap_enforced(self) -> None:
        header = "asset_id,algorithm,internet_facing,data_retention_years,cnsa2_milestone"
        rows = [header] + [f"asset-{i},RSA-2048,false,1.0,2033" for i in range(5)]
        original_cap = pqc_risk_scorer.MAX_CSV_ROWS
        try:
            pqc_risk_scorer.MAX_CSV_ROWS = 3
            with tempfile.TemporaryDirectory() as tmp:
                csv_path = Path(tmp) / "too_many.csv"
                csv_path.write_text("\n".join(rows) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    pqc_risk_scorer.load_findings_file(csv_path)
        finally:
            pqc_risk_scorer.MAX_CSV_ROWS = original_cap

    def test_json_ingestion_list_and_wrapped_object(self) -> None:
        payload = {
            "findings": [
                {
                    "asset_id": "api-tls-1",
                    "algorithm": "RSA-2048",
                    "internet_facing": True,
                    "data_retention_years": 8,
                    "cnsa2_milestone": "2030",
                    "cvss_v4": 0.0,
                    "epss": 0.0,
                    "kev_listed": False,
                    "scanner_severity": "Informational",
                },
                {
                    "asset_id": "pqc-signer-1",
                    "algorithm": "FIPS-204",
                    "internet_facing": False,
                    "data_retention_years": 3,
                    "cnsa2_milestone": "2035",
                    "cvss_v4": 0.0,
                    "epss": 0.0,
                    "kev_listed": False,
                    "scanner_severity": "Informational",
                },
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "findings.json"
            json_path.write_text(
                json.dumps(payload, allow_nan=False),
                encoding="utf-8",
            )
            findings = pqc_risk_scorer.load_findings_file(json_path)
            results = pqc_risk_scorer.score_findings(findings)

        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].score, 70.0)
        self.assertEqual(results[0].severity, "HIGH")
        self.assertEqual(results[1].algorithm_status, "pqc_ready")
        self.assertEqual(results[1].score, 0.0)
        self.assertEqual(results[1].severity, "LOW")

    def test_rejects_nan_inf_and_out_of_range_inputs(self) -> None:
        invalid_cases = [
            dict(cvss_v4=math.nan),
            dict(cvss_v4=math.inf),
            dict(cvss_v4=-math.inf),
            dict(cvss_v4=11.0),
            dict(cvss_v4=-0.1),
            dict(cvss_v4=True),
            dict(epss=math.nan),
            dict(epss=math.inf),
            dict(epss=1.5),
            dict(epss=-0.05),
            dict(data_retention_years=-1.0),
            dict(data_retention_years=math.nan),
            dict(data_retention_years=math.inf),
            dict(cnsa2_milestone="2029"),
            dict(algorithm=""),
            dict(compliance_profile="invalid_profile"),
            dict(primitive_role="invalid_role"),
        ]
        for overrides in invalid_cases:
            base: dict[str, object] = {
                "asset_id": "neg-test-asset",
                "algorithm": "RSA-2048",
                "internet_facing": True,
                "data_retention_years": 5.0,
                "cnsa2_milestone": "2030",
                "cvss_v4": 0.0,
                "epss": 0.0,
                "kev_listed": False,
            }
            base.update(overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    pqc_risk_scorer.score_asset(pqc_risk_scorer.AssetFinding(**base))  # type: ignore[arg-type]

    def test_rejects_raw_json_nan_constant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "nan_findings.json"
            bad_json.write_text(
                '[{"asset_id":"a","algorithm":"RSA-2048","internet_facing":true,'
                '"data_retention_years":5,"cnsa2_milestone":"2030","cvss_v4":NaN}]',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pqc_risk_scorer.load_findings_file(bad_json)

    def test_rejects_symlink_input_and_output_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            real_in = tmp_dir / "real.json"
            real_in.write_text("[]", encoding="utf-8")
            link_in = tmp_dir / "link.json"
            try:
                os.symlink(real_in, link_in)
            except (OSError, NotImplementedError):
                self.skipTest("OS environment does not permit symlink creation")

            with self.assertRaises(ValueError):
                pqc_risk_scorer.load_findings_file(link_in)

            target_out = tmp_dir / "target_receipt.json"
            link_out = tmp_dir / "link_receipt.json"
            os.symlink(target_out, link_out)
            receipt = pqc_risk_scorer.build_receipt(
                pqc_risk_scorer.score_findings(pqc_risk_scorer.demo_findings()),
                source_label="demo",
            )
            with self.assertRaises(ValueError):
                pqc_risk_scorer.write_receipt(receipt, link_out)

    def test_receipt_verification_and_recomputed_hash_forgery_rejected(self) -> None:
        results = pqc_risk_scorer.score_findings(pqc_risk_scorer.demo_findings())
        receipt = pqc_risk_scorer.build_receipt(results, source_label="demo")

        ok, errors = pqc_risk_scorer.verify_receipt(receipt)
        self.assertTrue(ok, f"Fresh receipt should verify cleanly: {errors}")
        self.assertEqual(errors, [])

        # Tamper with an asset score WITHOUT recomputing hashes
        tampered = copy.deepcopy(receipt)
        tampered["results"][0]["score"] = 10.0
        ok_tampered, tampered_errors = pqc_risk_scorer.verify_receipt(tampered)
        self.assertFalse(ok_tampered)
        self.assertTrue(
            any("Tamper detected" in err for err in tampered_errors),
            f"Expected tamper error, got: {tampered_errors}",
        )

        # CRITICAL NEGATIVE TEST: Attacker edits score/severity/floors AND recomputes SHA-256!
        forged_body = copy.deepcopy(receipt)
        forged_body["results"][0]["score"] = 10.0
        forged_body["results"][0]["pqc_risk_score"] = 10.0
        forged_body["results"][0]["weighted_score"] = 10.0
        forged_body["results"][0]["severity"] = "LOW"
        forged_body["results"][0]["triggered_floors"] = []
        forged_body["summary"]["severity_counts"]["HIGH"] -= 1
        forged_body["summary"]["severity_counts"]["LOW"] += 1
        forged_body["summary"]["floors_triggered_count"] -= 1
        forged_receipt = _recompute_receipt_hashes(forged_body)

        ok_forged, forged_errors = pqc_risk_scorer.verify_receipt(forged_receipt)
        self.assertFalse(
            ok_forged,
            "verify_receipt MUST fail closed when a score is forged even with valid SHA-256!",
        )
        self.assertTrue(
            any("Recomputation mismatch" in err for err in forged_errors),
            f"Expected recomputation mismatch error, got: {forged_errors}",
        )

        # Round-trip atomic write (0o600, no orphan tmp files) & verify on disk
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            receipt_path = tmp_dir / "pqc-receipt.json"
            pqc_risk_scorer.write_receipt(receipt, receipt_path)

            if os.name == "posix":
                mode = stat.S_IMODE(os.lstat(receipt_path).st_mode)
                self.assertEqual(mode, 0o600)
            leftovers = [p.name for p in tmp_dir.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            ok_disk, disk_errors, parsed = pqc_risk_scorer.read_and_verify_receipt(receipt_path)
            self.assertTrue(ok_disk, f"Disk receipt verification failed: {disk_errors}")
            self.assertIsNotNone(parsed)

            # Write forged receipt with recomputed hashes to disk -> CLI --verify-receipt MUST fail
            receipt_path.write_text(
                json.dumps(forged_receipt, indent=2, sort_keys=True, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                rc = pqc_risk_scorer.main(["--verify-receipt", str(receipt_path)])
            self.assertEqual(rc, 1)
            self.assertIn("VERIFICATION FAILED", stderr_buf.getvalue())

    def test_format_table_strips_ansi_and_control_characters(self) -> None:
        evil_result = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="\x1b[31mportal\x1b[0m\r\n\x07\u202eevil",
                algorithm="RSA-2048",
                internet_facing=False,
                data_retention_years=0.25,
                cnsa2_milestone="2033",
            )
        )
        rendered = pqc_risk_scorer._format_table([evil_result], "a" * 64)
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\r", rendered)
        self.assertNotIn("\x07", rendered)
        self.assertNotIn("\u202e", rendered)
        self.assertIn("portalevil", rendered)


class TestPQCRiskScorerCLI(unittest.TestCase):
    """Verify portable CLI behavior for --demo, --compliance-profile, and --verify-receipt."""

    def test_cli_demo_exits_zero_and_verifies_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "demo-receipt.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "pqc_risk_scorer.py"),
                    "--demo",
                    "--output-receipt",
                    str(receipt_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            self.assertIn("asset-a-public-portal", proc.stdout)
            self.assertIn("70.00", proc.stdout)
            self.assertIn("asset-b-internal-ci-cache", proc.stdout)
            self.assertIn("36.25", proc.stdout)
            self.assertIn("asset-c-legacy-gateway", proc.stdout)
            self.assertIn("asset-d-migrated-pqc-gateway", proc.stdout)
            self.assertIn("0.00", proc.stdout)
            self.assertTrue(receipt_path.is_file())

            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                verify_rc = pqc_risk_scorer.main(["--verify-receipt", str(receipt_path)])
            self.assertEqual(verify_rc, 0)
            self.assertIn("VERIFIED:", stdout_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
