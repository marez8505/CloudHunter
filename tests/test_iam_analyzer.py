"""Tests for IAM analyzer."""

import pytest
from cloudhunter.analyzers.iam_analyzer import IAMAnalyzer
from cloudhunter.utils import Severity


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_config(**overrides):
    """Base misconfigured AWS IAM config."""
    base = {
        "provider": "AWS",
        "iam": {
            "users": [
                {
                    "username": "admin",
                    "mfa_enabled": False,
                    "console_access": True,
                    "access_keys": [{"key_id": "AKIAADMIN001", "age_days": 400, "last_used_days": 5, "status": "Active"}],
                    "groups": ["Administrators"],
                    "inline_policies": [],
                    "attached_policies": ["AdministratorAccess"],
                    "last_activity_days": 5,
                },
                {
                    "username": "service-account",
                    "mfa_enabled": False,
                    "console_access": False,
                    "service_account": True,
                    "access_keys": [{"key_id": "AKIASVC001", "age_days": 720, "last_used_days": 1, "status": "Active"}],
                    "groups": [],
                    "inline_policies": [],
                    "attached_policies": ["AdministratorAccess"],
                    "last_activity_days": 1,
                },
            ],
            "roles": [],
            "policies": [
                {
                    "name": "AdministratorAccess",
                    "type": "managed",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                    },
                }
            ],
            "groups": [],
            "service_accounts": [],
            "members": [],
        }
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestIAMAnalyzer:

    def test_detects_missing_mfa_admin(self):
        config   = _make_config()
        analyzer = IAMAnalyzer(config, "AWS")
        findings = analyzer.analyze()
        mfa_findings = [f for f in findings if "MFA" in f.title]
        assert len(mfa_findings) >= 1
        # Admin without MFA should be CRITICAL
        admin_mfa = [f for f in mfa_findings if "admin" in f.resource]
        assert any(f.severity == Severity.CRITICAL for f in admin_mfa)

    def test_detects_stale_access_key(self):
        config   = _make_config()
        analyzer = IAMAnalyzer(config, "AWS")
        findings = analyzer.analyze()
        stale_key_findings = [f for f in findings if "400" in f.title and "days old" in f.title]
        assert len(stale_key_findings) >= 1
        assert stale_key_findings[0].severity == Severity.HIGH

    def test_detects_service_account_admin(self):
        config   = _make_config()
        analyzer = IAMAnalyzer(config, "AWS")
        findings = analyzer.analyze()
        svc_admin = [f for f in findings if "service-account" in f.resource and "admin" in f.title.lower()]
        assert len(svc_admin) >= 1
        assert svc_admin[0].severity == Severity.CRITICAL

    def test_detects_wildcard_policy(self):
        config   = _make_config()
        analyzer = IAMAnalyzer(config, "AWS")
        findings = analyzer.analyze()
        wildcard = [f for f in findings if "Action:*" in f.title or "wildcard" in f.title.lower() or "AdministratorAccess" in f.title]
        assert len(wildcard) >= 1

    def test_no_findings_on_clean_config(self):
        config = {
            "provider": "AWS",
            "iam": {
                "users": [
                    {
                        "username": "good-user",
                        "mfa_enabled": True,
                        "console_access": True,
                        "access_keys": [{"key_id": "AKIAGOOD001", "age_days": 30, "last_used_days": 1, "status": "Active"}],
                        "groups": ["ReadOnly"],
                        "inline_policies": [],
                        "attached_policies": ["ReadOnlyAccess"],
                        "last_activity_days": 1,
                    }
                ],
                "roles": [],
                "policies": [],
                "groups": [],
                "service_accounts": [],
                "members": [],
            }
        }
        analyzer = IAMAnalyzer(config, "AWS")
        findings = analyzer.analyze()
        # Should have no critical findings
        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0

    def test_unused_key_detection(self):
        config = {
            "provider": "AWS",
            "iam": {
                "users": [
                    {
                        "username": "dormant-user",
                        "mfa_enabled": True,
                        "console_access": False,
                        "access_keys": [
                            {"key_id": "AKIADORM001", "age_days": 60, "last_used_days": 120, "status": "Active"}
                        ],
                        "groups": [],
                        "inline_policies": [],
                        "attached_policies": ["ReadOnlyAccess"],
                        "last_activity_days": 120,
                    }
                ],
                "roles": [], "policies": [], "groups": [],
                "service_accounts": [], "members": [],
            }
        }
        analyzer = IAMAnalyzer(config, "AWS")
        findings = analyzer.analyze()
        unused = [f for f in findings if "unused" in f.title.lower() or "inactive" in f.title.lower()]
        assert len(unused) >= 1

    def test_gcp_allUsers_binding(self):
        config = {
            "provider": "GCP",
            "iam": {
                "members": [
                    {"email": "allUsers", "type": "allUsers", "roles": ["roles/viewer"]},
                ],
                "users": [],
                "service_accounts": [],
                "roles": [],
                "policies": [],
                "groups": [],
            }
        }
        analyzer = IAMAnalyzer(config, "GCP")
        findings = analyzer.analyze()
        public = [f for f in findings if "allUsers" in f.title]
        assert len(public) >= 1
        assert public[0].severity == Severity.CRITICAL

    def test_gcp_service_account_owner_role(self):
        config = {
            "provider": "GCP",
            "iam": {
                "service_accounts": [
                    {
                        "email": "svc@project.iam.gserviceaccount.com",
                        "roles": ["roles/owner"],
                        "key_age_days": 30,
                        "keys_count": 1,
                        "disabled": False,
                    }
                ],
                "users": [],
                "roles": [],
                "policies": [],
                "groups": [],
                "members": [],
            }
        }
        analyzer = IAMAnalyzer(config, "GCP")
        findings = analyzer.analyze()
        owner = [f for f in findings if "roles/owner" in f.title or "owner" in f.title.lower()]
        assert len(owner) >= 1
        assert owner[0].severity in (Severity.CRITICAL, Severity.HIGH)

    def test_cross_account_admin_role(self):
        config = {
            "provider": "AWS",
            "iam": {
                "users": [],
                "service_accounts": [],
                "members": [],
                "policies": [],
                "groups": [],
                "roles": [
                    {
                        "name": "CrossAcctAdmin",
                        "attached_policies": ["AdministratorAccess"],
                        "trust_policy": {"principal": "arn:aws:iam::987654321098:root", "external_account": True},
                        "last_used_days": 5,
                    }
                ],
            }
        }
        analyzer = IAMAnalyzer(config, "AWS")
        findings = analyzer.analyze()
        cross = [f for f in findings if "cross" in f.title.lower() or "external" in f.title.lower()]
        assert len(cross) >= 1
        assert cross[0].severity == Severity.CRITICAL
