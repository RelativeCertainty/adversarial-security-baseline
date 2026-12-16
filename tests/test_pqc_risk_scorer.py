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
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from python import pqc_risk_scorer

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPQCRiskFormula(unittest.TestCase):
    """Verify exact 0-100 PQC Risk Formula, worked examples, and floor rules."""

    def test_demo_worked_examples(self) -> None:
        results = {r.asset_id: r for r in pqc_risk_scorer.score_findings(pqc_risk_scorer.demo_findings())}

        # Asset A: public portal RSA-2048 -> 66.25 lifted to 70.0 HIGH via Floor Rule 2
        asset_a = results["asset-a-public-portal"]
        self.assertEqual(asset_a.algorithm_status, "classical_migration_required")
        self.assertEqual(asset_a.algorithm_exposure, 75.0)
        self.assertEqual(asset_a.hndl_data_horizon, 100.0)
        self.assertEqual(asset_a.migration_deadline, 75.0)
        self.assertEqual(asset_a.active_cve_escalator, 0.0)
        self.assertEqual(asset_a.weighted_score, 66.25)
        self.assertEqual(asset_a.score, 70.0)
        self.assertEqual(asset_a.severity, "HIGH")
        self.assertEqual(
            asset_a.triggered_floors,
            (pqc_risk_scorer.FLOOR_RULE_2_ID,),
        )

        # Asset B: internal CI cache RSA-2048 -> 40.0 MEDIUM
        asset_b = results["asset-b-internal-ci-cache"]
        self.assertEqual(asset_b.algorithm_status, "classical_migration_required")
        self.assertEqual(asset_b.algorithm_exposure, 75.0)
        self.assertEqual(asset_b.hndl_data_horizon, 15.0)
        self.assertEqual(asset_b.migration_deadline, 50.0)
        self.assertEqual(asset_b.active_cve_escalator, 0.0)
        self.assertEqual(asset_b.weighted_score, 40.0)
        self.assertEqual(asset_b.score, 40.0)
        self.assertEqual(asset_b.severity, "MEDIUM")
        self.assertEqual(asset_b.triggered_floors, ())

        # Asset C: legacy RSA-1024 + CVSS 9.1 -> >= 90.0 CRITICAL via Floor Rule 1
        asset_c = results["asset-c-legacy-gateway"]
        self.assertEqual(asset_c.algorithm_status, "deprecated_immediate_risk")
        self.assertEqual(asset_c.algorithm_exposure, 100.0)
        self.assertGreaterEqual(asset_c.score, 90.0)
        self.assertEqual(asset_c.severity, "CRITICAL")
        self.assertIn(pqc_risk_scorer.FLOOR_RULE_1_ID, asset_c.triggered_floors)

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
        # 0.35*100 + 0.25*15 + 0.20*15 + 0.20*0 = 41.75 -> lifted to 90.0 CRITICAL
        self.assertEqual(deprecated_low_raw.weighted_score, 41.75)
        self.assertEqual(deprecated_low_raw.score, 90.0)
        self.assertEqual(deprecated_low_raw.severity, "CRITICAL")
        self.assertEqual(
            deprecated_low_raw.triggered_floors,
            (pqc_risk_scorer.FLOOR_RULE_1_ID,),
        )

        # KEV-listed active exploit on an otherwise PQC-ready service
        kev_pqc = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="pqc-gateway-kev",
                algorithm="ML-KEM",
                internet_facing=False,
                data_retention_years=1.0,
                cnsa2_milestone="2035",
                cvss_v4=7.5,
                epss=0.10,
                kev_listed=True,
            )
        )
        # 0.35*0 + 0.25*15 + 0.20*15 + 0.20*100 = 26.75 -> lifted to 90.0 CRITICAL
        self.assertEqual(kev_pqc.weighted_score, 26.75)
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

    def test_hybrid_and_pqc_ready_assets_score_low(self) -> None:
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
        # 0.35*25 + 0.25*55 + 0.20*50 + 0.20*0 = 8.75 + 13.75 + 10.0 = 32.50 LOW
        self.assertEqual(hybrid_res.algorithm_status, "hybrid_ready")
        self.assertEqual(hybrid_res.weighted_score, 32.5)
        self.assertEqual(hybrid_res.score, 32.5)
        self.assertEqual(hybrid_res.severity, "LOW")
        self.assertEqual(hybrid_res.triggered_floors, ())

        pqc_res = pqc_risk_scorer.score_asset(
            pqc_risk_scorer.AssetFinding(
                asset_id="signing-service-mldsa",
                algorithm="ML-DSA",
                internet_facing=True,
                data_retention_years=10.0,
                cnsa2_milestone="2035",
                cvss_v4=0.0,
                epss=0.0,
                kev_listed=False,
            )
        )
        # 0.35*0 + 0.25*100 + 0.20*15 + 0.20*0 = 28.00 LOW
        self.assertEqual(pqc_res.algorithm_status, "pqc_ready")
        self.assertEqual(pqc_res.weighted_score, 28.0)
        self.assertEqual(pqc_res.score, 28.0)
        self.assertEqual(pqc_res.severity, "LOW")
        self.assertEqual(pqc_res.triggered_floors, ())

    def test_all_documented_algorithm_tokens_classify_correctly(self) -> None:
        cases = [
            ("RSA-1024", "deprecated_immediate_risk", 100.0),
            ("SHA-1", "deprecated_immediate_risk", 100.0),
            ("3DES", "deprecated_immediate_risk", 100.0),
            ("TLS 1.0", "deprecated_immediate_risk", 100.0),
            ("TLS 1.1", "deprecated_immediate_risk", 100.0),
            ("MD5", "deprecated_immediate_risk", 100.0),
            ("RC4", "deprecated_immediate_risk", 100.0),
            ("RSA-2048", "classical_migration_required", 75.0),
            ("RSA-3072", "classical_migration_required", 75.0),
            ("RSA-4096", "classical_migration_required", 75.0),
            ("ECDSA", "classical_migration_required", 75.0),
            ("ECDHE", "classical_migration_required", 75.0),
            ("DH", "classical_migration_required", 75.0),
            ("DSA", "classical_migration_required", 75.0),
            ("X25519", "classical_migration_required", 75.0),
            ("Ed25519", "classical_migration_required", 75.0),
            ("X25519MLKEM768", "hybrid_ready", 25.0),
            ("SecP256r1MLKEM768", "hybrid_ready", 25.0),
            ("hybrid", "hybrid_ready", 25.0),
            ("ML-KEM", "pqc_ready", 0.0),
            ("ML-DSA", "pqc_ready", 0.0),
            ("SLH-DSA", "pqc_ready", 0.0),
            ("FIPS-203", "pqc_ready", 0.0),
            ("FIPS-204", "pqc_ready", 0.0),
            ("FIPS-205", "pqc_ready", 0.0),
        ]
        for token, expected_status, expected_score in cases:
            with self.subTest(algorithm=token):
                status, score = pqc_risk_scorer.classify_algorithm(token)
                self.assertEqual(status, expected_status)
                self.assertEqual(score, expected_score)

    def test_hndl_milestones_and_epss_precedence(self) -> None:
        # Mosca exposed forces HNDL=100 even when internal + short retention
        self.assertEqual(
            pqc_risk_scorer.score_hndl_horizon(
                internet_facing=False,
                data_retention_years=1.0,
                mosca_exposed=True,
            ),
            100.0,
        )
        # Internal long retention (not Mosca-flagged) -> 55
        self.assertEqual(
            pqc_risk_scorer.score_hndl_horizon(
                internet_facing=False,
                data_retention_years=10.0,
                mosca_exposed=False,
            ),
            55.0,
        )
        # Internet-facing 2..5 years -> 55
        self.assertEqual(
            pqc_risk_scorer.score_hndl_horizon(
                internet_facing=True,
                data_retention_years=5.0,
            ),
            55.0,
        )
        # Ephemeral < 2 years -> 15
        self.assertEqual(
            pqc_risk_scorer.score_hndl_horizon(
                internet_facing=True,
                data_retention_years=1.5,
            ),
            15.0,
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
    """Verify CSV/JSON CBOM-optional ingestion, input validation, and receipts."""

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
        self.assertEqual(results[1].score, 40.0)
        self.assertEqual(results[1].severity, "MEDIUM")
        self.assertEqual(results[2].severity, "LOW")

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
            dict(algorithm="UNKNOWN-CIPHER-999"),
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

    def test_receipt_verification_and_tamper_detection(self) -> None:
        results = pqc_risk_scorer.score_findings(pqc_risk_scorer.demo_findings())
        receipt = pqc_risk_scorer.build_receipt(results, source_label="demo")

        ok, errors = pqc_risk_scorer.verify_receipt(receipt)
        self.assertTrue(ok, f"Fresh receipt should verify cleanly: {errors}")
        self.assertEqual(errors, [])

        # Tamper with an asset score after receipt emission
        tampered = copy.deepcopy(receipt)
        tampered["results"][0]["score"] = 10.0
        ok_tampered, tampered_errors = pqc_risk_scorer.verify_receipt(tampered)
        self.assertFalse(ok_tampered)
        self.assertTrue(
            any("Tamper detected" in err for err in tampered_errors),
            f"Expected tamper error, got: {tampered_errors}",
        )

        # Round-trip write & verify on disk
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "pqc-receipt.json"
            pqc_risk_scorer.write_receipt(receipt, receipt_path)
            ok_disk, disk_errors, parsed = pqc_risk_scorer.read_and_verify_receipt(receipt_path)
            self.assertTrue(ok_disk, f"Disk receipt verification failed: {disk_errors}")
            self.assertIsNotNone(parsed)

            # Corrupt file on disk and ensure CLI --verify-receipt exits non-zero
            tampered_disk = copy.deepcopy(parsed)
            assert isinstance(tampered_disk, dict)
            tampered_disk["results"][0]["severity"] = "LOW"
            receipt_path.write_text(
                json.dumps(tampered_disk, indent=2, sort_keys=True, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                rc = pqc_risk_scorer.main(["--verify-receipt", str(receipt_path)])
            self.assertEqual(rc, 1)
            self.assertIn("VERIFICATION FAILED", stderr_buf.getvalue())


class TestPQCRiskScorerCLI(unittest.TestCase):
    """Verify portable CLI behavior for --demo, --output-receipt, and --verify-receipt."""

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
            self.assertIn("40.00", proc.stdout)
            self.assertIn("asset-c-legacy-gateway", proc.stdout)
            self.assertTrue(receipt_path.is_file())

            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                verify_rc = pqc_risk_scorer.main(["--verify-receipt", str(receipt_path)])
            self.assertEqual(verify_rc, 0)
            self.assertIn("VERIFIED:", stdout_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
