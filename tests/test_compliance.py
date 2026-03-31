"""Tests for compliance framework mappers."""

import pytest
from cloudhunter.compliance.cis_cloud   import CISCloudMapper
from cloudhunter.compliance.soc2_mapper import SOC2Mapper
from cloudhunter.compliance.nist_cloud  import NISTCloudMapper
from cloudhunter.utils import AuditResult, Finding, Severity


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_result(provider="AWS", findings=None):
    result = AuditResult(provider=provider, config_file="test.json")
    for f in (findings or []):
        result.add(f)
    return result


def _critical_iam_finding():
    return Finding(
        check_id    = "AWS-IAM-001",
        title       = "Root account MFA not enabled",
        severity    = Severity.CRITICAL,
        description = "Root has no MFA",
        resource    = "Root Account",
        provider    = "AWS",
        category    = "IAM",
        remediation = "Enable MFA",
        references  = ["CIS AWS 1.5"],
        compliance  = {
            "CIS_AWS":    ["1.5"],
            "NIST_800_53": ["IA-2"],
            "SOC2":       ["CC6.1"],
        },
    )


def _storage_finding():
    return Finding(
        check_id    = "AWS-STOR-PUBLIC",
        title       = "S3 bucket is publicly accessible",
        severity    = Severity.CRITICAL,
        description = "Public bucket",
        resource    = "S3/bucket",
        provider    = "AWS",
        category    = "Storage",
        remediation = "Block public access",
        references  = ["CIS AWS 2.1.5"],
        compliance  = {
            "CIS_AWS":    ["2.1.5"],
            "NIST_800_53": ["AC-3", "SC-7"],
            "SOC2":       ["CC6.1", "C1.1"],
        },
    )


def _network_finding():
    return Finding(
        check_id    = "AWS-NET-22",
        title       = "Port 22 (SSH) open to 0.0.0.0/0",
        severity    = Severity.CRITICAL,
        description = "SSH open",
        resource    = "SG/web",
        provider    = "AWS",
        category    = "Network",
        remediation = "Restrict source",
        references  = ["CIS AWS 5.2"],
        compliance  = {
            "CIS_AWS":    ["5.2"],
            "NIST_800_53": ["SC-7"],
            "SOC2":       ["CC6.6"],
        },
    )


# ---------------------------------------------------------------------------
# CIS Tests
# ---------------------------------------------------------------------------

class TestCISCloudMapper:

    def test_empty_result_perfect_score(self):
        result = _make_result()
        mapper = CISCloudMapper("AWS")
        report = mapper.map_findings(result)
        assert report["compliance_score"] == 100.0
        assert report["failed"] == 0

    def test_failed_controls_reduce_score(self):
        result = _make_result(findings=[_critical_iam_finding()])
        mapper = CISCloudMapper("AWS")
        report = mapper.map_findings(result)
        assert report["compliance_score"] < 100.0
        assert "1.5" in report["failed_controls"]

    def test_multiple_findings_mapped(self):
        findings = [_critical_iam_finding(), _storage_finding(), _network_finding()]
        result   = _make_result(findings=findings)
        mapper   = CISCloudMapper("AWS")
        report   = mapper.map_findings(result)
        assert "1.5"   in report["failed_controls"]
        assert "2.1.5" in report["failed_controls"]
        assert "5.2"   in report["failed_controls"]

    def test_report_structure(self):
        result = _make_result()
        mapper = CISCloudMapper("AWS")
        report = mapper.map_findings(result)
        required_keys = [
            "framework", "provider", "total_controls", "passed",
            "failed", "compliance_score", "level1_score",
            "failed_controls", "passed_controls", "by_category", "controls",
        ]
        for key in required_keys:
            assert key in report, f"Missing key: {key}"

    def test_azure_cis_mapper(self):
        result = _make_result(provider="Azure")
        mapper = CISCloudMapper("Azure")
        report = mapper.map_findings(result)
        assert report["provider"] == "Azure"
        assert "CIS Azure" in report["framework"]

    def test_gcp_cis_mapper(self):
        result = _make_result(provider="GCP")
        mapper = CISCloudMapper("GCP")
        report = mapper.map_findings(result)
        assert report["provider"] == "GCP"
        assert "GCP" in report["framework"]

    def test_control_findings_populated(self):
        finding  = _critical_iam_finding()
        result   = _make_result(findings=[finding])
        mapper   = CISCloudMapper("AWS")
        report   = mapper.map_findings(result)
        # Control 1.5 should have this finding listed
        ctrl_findings = report["controls"].get("1.5", {}).get("findings", [])
        assert len(ctrl_findings) >= 1
        assert ctrl_findings[0]["check_id"] == "AWS-IAM-001"

    def test_by_category_breakdown(self):
        findings = [_critical_iam_finding(), _storage_finding()]
        result   = _make_result(findings=findings)
        mapper   = CISCloudMapper("AWS")
        report   = mapper.map_findings(result)
        assert "IAM"     in report["by_category"]
        assert "Storage" in report["by_category"]


# ---------------------------------------------------------------------------
# SOC 2 Tests
# ---------------------------------------------------------------------------

class TestSOC2Mapper:

    def test_empty_result_perfect_score(self):
        result = _make_result()
        mapper = SOC2Mapper()
        report = mapper.map_findings(result)
        assert report["compliance_score"] == 100.0

    def test_iam_finding_impacts_cc6_1(self):
        result = _make_result(findings=[_critical_iam_finding()])
        mapper = SOC2Mapper()
        report = mapper.map_findings(result)
        assert "CC6.1" in report["impacted_criteria"]

    def test_network_finding_impacts_cc6_6(self):
        result = _make_result(findings=[_network_finding()])
        mapper = SOC2Mapper()
        report = mapper.map_findings(result)
        assert "CC6.6" in report["impacted_criteria"]

    def test_storage_finding_impacts_c1_1(self):
        result = _make_result(findings=[_storage_finding()])
        mapper = SOC2Mapper()
        report = mapper.map_findings(result)
        assert "C1.1" in report["impacted_criteria"]

    def test_report_structure(self):
        result = _make_result()
        mapper = SOC2Mapper()
        report = mapper.map_findings(result)
        required_keys = [
            "framework", "total_criteria", "passed", "impacted",
            "compliance_score", "impacted_criteria", "by_category", "criteria",
        ]
        for key in required_keys:
            assert key in report, f"Missing key: {key}"

    def test_score_decreases_with_findings(self):
        empty_result = _make_result()
        full_result  = _make_result(findings=[
            _critical_iam_finding(), _storage_finding(), _network_finding()
        ])
        mapper = SOC2Mapper()
        empty_score = mapper.map_findings(empty_result)["compliance_score"]
        full_score  = mapper.map_findings(full_result)["compliance_score"]
        assert full_score < empty_score


# ---------------------------------------------------------------------------
# NIST 800-53 Tests
# ---------------------------------------------------------------------------

class TestNISTCloudMapper:

    def test_empty_result_perfect_score(self):
        result = _make_result()
        mapper = NISTCloudMapper()
        report = mapper.map_findings(result)
        assert report["overall_score"] == 100.0

    def test_iam_finding_impacts_ia_2(self):
        result = _make_result(findings=[_critical_iam_finding()])
        mapper = NISTCloudMapper()
        report = mapper.map_findings(result)
        assert "IA-2" in report["impacted_controls"]

    def test_network_finding_impacts_sc_7(self):
        result = _make_result(findings=[_network_finding()])
        mapper = NISTCloudMapper()
        report = mapper.map_findings(result)
        assert "SC-7" in report["impacted_controls"]

    def test_fedramp_scores_present(self):
        result = _make_result()
        mapper = NISTCloudMapper()
        report = mapper.map_findings(result)
        assert "fedramp_low_score"      in report
        assert "fedramp_moderate_score" in report
        assert "fedramp_high_score"     in report

    def test_fedramp_scores_decrease_with_critical_findings(self):
        empty_result = _make_result()
        full_result  = _make_result(findings=[
            _critical_iam_finding(), _storage_finding(), _network_finding()
        ])
        mapper = NISTCloudMapper()
        empty_low = mapper.map_findings(empty_result)["fedramp_low_score"]
        full_low  = mapper.map_findings(full_result)["fedramp_low_score"]
        assert full_low < empty_low

    def test_by_family_breakdown(self):
        result = _make_result(findings=[_critical_iam_finding(), _network_finding()])
        mapper = NISTCloudMapper()
        report = mapper.map_findings(result)
        # Should have IA and SC families
        families = report["by_family"]
        assert "Identification & Auth" in families
        assert "System & Comm Protection" in families

    def test_control_status_impacted(self):
        result = _make_result(findings=[_critical_iam_finding()])
        mapper = NISTCloudMapper()
        report = mapper.map_findings(result)
        ia2 = report["controls"].get("IA-2", {})
        assert ia2.get("status") == "IMPACTED"
        assert len(ia2.get("findings", [])) >= 1

    def test_report_structure(self):
        result = _make_result()
        mapper = NISTCloudMapper()
        report = mapper.map_findings(result)
        required_keys = [
            "framework", "total_controls", "passed", "impacted",
            "overall_score", "fedramp_low_score", "fedramp_moderate_score",
            "fedramp_high_score", "impacted_controls", "by_family", "controls",
        ]
        for key in required_keys:
            assert key in report, f"Missing key: {key}"
