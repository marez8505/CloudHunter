"""Tests for attack path and privilege escalation analysis."""

import pytest
from cloudhunter.attack_paths.path_finder        import AttackPathFinder
from cloudhunter.attack_paths.privilege_escalation import PrivilegeEscalationAnalyzer
from cloudhunter.utils import Severity


def _aws_config_with_stale_svc_admin():
    return {
        "provider": "AWS",
        "iam": {
            "users": [
                {
                    "username": "service-account",
                    "mfa_enabled": False,
                    "console_access": False,
                    "service_account": True,
                    "access_keys": [
                        {"key_id": "AKIASVC001", "age_days": 720, "last_used_days": 5, "status": "Active"}
                    ],
                    "groups": [],
                    "inline_policies": [],
                    "attached_policies": ["AdministratorAccess"],
                    "last_activity_days": 5,
                }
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
        },
        "s3_buckets": [
            {"name": "company-backups", "public_access": True, "encryption": "none",
             "versioning": False, "logging": False},
        ],
        "security_groups": [],
        "ec2_instances": [],
        "cloudtrail": {"enabled": False, "multi_region": False, "log_validation": False},
    }


def _aws_config_with_cross_account_role():
    return {
        "provider": "AWS",
        "iam": {
            "users": [],
            "roles": [
                {
                    "name": "CrossAccountAdmin",
                    "attached_policies": ["AdministratorAccess"],
                    "trust_policy": {
                        "principal": "arn:aws:iam::987654321:root",
                        "external_account": True,
                    },
                    "last_used_days": 5,
                }
            ],
            "policies": [],
            "groups": [],
            "service_accounts": [],
            "members": [],
        },
        "s3_buckets": [],
        "security_groups": [],
        "ec2_instances": [],
        "cloudtrail": {"enabled": True, "multi_region": True},
    }


def _aws_config_with_ssrf_risk():
    return {
        "provider": "AWS",
        "iam": {
            "users": [],
            "roles": [
                {
                    "name": "EC2AdminRole",
                    "attached_policies": ["AdministratorAccess"],
                    "trust_policy": {"principal": "ec2.amazonaws.com"},
                    "last_used_days": 1,
                }
            ],
            "policies": [],
            "groups": [],
            "service_accounts": [],
            "members": [],
        },
        "s3_buckets": [],
        "security_groups": [],
        "ec2_instances": [
            {
                "id": "i-001",
                "name": "web-server",
                "public_ip": "54.123.45.67",
                "private_ip": "10.0.1.10",
                "security_groups": ["sg-001"],
                "iam_role": "EC2AdminRole",
                "ebs_volumes": [],
                "imdsv2_required": False,
                "monitoring_enabled": True,
            }
        ],
        "cloudtrail": {"enabled": True, "multi_region": True, "cloudwatch_logs_enabled": False},
    }


class TestPrivilegeEscalationAnalyzer:

    def test_detects_wildcard_policy_escalation(self):
        config  = _aws_config_with_stale_svc_admin()
        pe      = PrivilegeEscalationAnalyzer(config, "AWS")
        paths   = pe.find_paths()
        wildcard = [p for p in paths if "wildcard" in p.path_id.lower() or "Wildcard" in p.title]
        assert len(wildcard) >= 1
        assert wildcard[0].severity == Severity.CRITICAL

    def test_detects_stale_service_account_key(self):
        config = _aws_config_with_stale_svc_admin()
        pe     = PrivilegeEscalationAnalyzer(config, "AWS")
        paths  = pe.find_paths()
        stale  = [p for p in paths if "Stale" in p.title or "stale" in p.path_id.lower()]
        assert len(stale) >= 1
        # Should be critical since admin service account
        assert stale[0].severity == Severity.CRITICAL

    def test_detects_cross_account_admin_trust(self):
        config = _aws_config_with_cross_account_role()
        pe     = PrivilegeEscalationAnalyzer(config, "AWS")
        paths  = pe.find_paths()
        cross  = [p for p in paths if "Cross" in p.title or "cross" in p.path_id.lower()]
        assert len(cross) >= 1
        assert cross[0].severity == Severity.CRITICAL

    def test_path_has_steps(self):
        config = _aws_config_with_stale_svc_admin()
        pe     = PrivilegeEscalationAnalyzer(config, "AWS")
        paths  = pe.find_paths()
        for path in paths:
            assert len(path.steps) > 0, f"Path {path.path_id} has no steps"

    def test_path_has_mitigations(self):
        config = _aws_config_with_stale_svc_admin()
        pe     = PrivilegeEscalationAnalyzer(config, "AWS")
        paths  = pe.find_paths()
        for path in paths:
            assert len(path.mitigations) > 0, f"Path {path.path_id} has no mitigations"

    def test_path_to_dict(self):
        config = _aws_config_with_stale_svc_admin()
        pe     = PrivilegeEscalationAnalyzer(config, "AWS")
        paths  = pe.find_paths()
        for path in paths:
            d = path.to_dict()
            assert "path_id"     in d
            assert "title"       in d
            assert "steps"       in d
            assert "severity"    in d
            assert "mitigations" in d


class TestAttackPathFinder:

    def test_detects_ssrf_attack_path(self):
        config = _aws_config_with_ssrf_risk()
        pf     = AttackPathFinder(config, "AWS")
        paths  = pf.find_paths()
        ssrf   = [p for p in paths if "SSRF" in p.title]
        assert len(ssrf) >= 1
        assert ssrf[0].severity == Severity.CRITICAL

    def test_detects_public_storage_breach(self):
        config = {
            "provider": "AWS",
            "iam": {"users": [], "roles": [], "policies": [], "groups": [], "service_accounts": [], "members": []},
            "s3_buckets": [
                {"name": "pub1", "public_access": True, "encryption": "AES256",
                 "versioning": True, "logging": True},
                {"name": "pub2", "public_access": True, "encryption": "none",
                 "versioning": False, "logging": False},
            ],
            "security_groups": [],
            "ec2_instances": [],
            "cloudtrail": {"enabled": True, "multi_region": True},
        }
        pf    = AttackPathFinder(config, "AWS")
        paths = pf.find_paths()
        pub   = [p for p in paths if "Public" in p.title or "public" in p.path_id.lower()]
        assert len(pub) >= 1
        assert pub[0].severity == Severity.CRITICAL

    def test_detects_no_logging_persistence_path(self):
        config = {
            "provider": "AWS",
            "iam": {"users": [], "roles": [], "policies": [], "groups": [], "service_accounts": [], "members": []},
            "s3_buckets": [],
            "security_groups": [],
            "ec2_instances": [],
            "cloudtrail": {"enabled": False, "multi_region": False, "cloudwatch_logs_enabled": False},
        }
        pf    = AttackPathFinder(config, "AWS")
        paths = pf.find_paths()
        log   = [p for p in paths if "Logging" in p.title or "logging" in p.path_id.lower()]
        assert len(log) >= 1

    def test_attack_path_mitre_techniques(self):
        config = _aws_config_with_ssrf_risk()
        pf    = AttackPathFinder(config, "AWS")
        paths = pf.find_paths()
        for path in paths:
            d = path.to_dict()
            # Each path must have MITRE techniques
            assert len(d["mitre_techniques"]) > 0

    def test_attack_path_nodes_have_steps(self):
        config = _aws_config_with_ssrf_risk()
        pf    = AttackPathFinder(config, "AWS")
        paths = pf.find_paths()
        for path in paths:
            d = path.to_dict()
            assert len(d["nodes"]) > 0, f"Path {d['path_id']} has no nodes"
            # Each node must have step number, action, technique
            for node in d["nodes"]:
                assert "step"      in node
                assert "action"    in node
                assert "technique" in node

    def test_clean_config_no_attack_paths(self):
        """A well-configured environment should yield fewer attack paths."""
        config = {
            "provider": "AWS",
            "iam": {
                "users": [
                    {
                        "username": "admin", "mfa_enabled": True, "console_access": True,
                        "service_account": False,
                        "access_keys": [{"key_id": "K1", "age_days": 30, "last_used_days": 1, "status": "Active"}],
                        "groups": [], "inline_policies": [], "attached_policies": ["AdministratorAccess"],
                        "last_activity_days": 1,
                    }
                ],
                "roles": [], "policies": [], "groups": [], "service_accounts": [], "members": [],
            },
            "s3_buckets": [
                {"name": "sec", "public_access": False, "encryption": "aws:kms",
                 "versioning": True, "logging": True}
            ],
            "security_groups": [],
            "ec2_instances": [],
            "rds": [],
            "cloudtrail": {"enabled": True, "multi_region": True, "cloudwatch_logs_enabled": True,
                           "log_validation": True},
        }
        pf    = AttackPathFinder(config, "AWS")
        pe    = PrivilegeEscalationAnalyzer(config, "AWS")
        paths = pf.find_paths() + pe.find_paths()
        critical = [p for p in paths if p.severity == Severity.CRITICAL]
        # Clean config should have no critical attack paths (may still have some HIGH)
        assert len(critical) == 0
