"""Tests for storage security analyzer."""

import pytest
from cloudhunter.analyzers.storage_analyzer import StorageAnalyzer
from cloudhunter.utils import Severity


def _aws_config(buckets):
    return {"provider": "AWS", "s3_buckets": buckets}


def _azure_config(accounts):
    return {"provider": "Azure", "storage_accounts": accounts}


def _gcp_config(buckets):
    return {"provider": "GCP", "cloud_storage": buckets}


class TestStorageAnalyzer:

    # --- AWS S3 ---

    def test_detects_public_s3_bucket(self):
        config = _aws_config([
            {"name": "public-bucket", "public_access": True, "encryption": "AES256",
             "versioning": True, "logging": True}
        ])
        findings = StorageAnalyzer(config, "AWS").analyze()
        public = [f for f in findings if "publicly accessible" in f.title]
        assert len(public) == 1
        assert public[0].severity == Severity.CRITICAL

    def test_detects_unencrypted_bucket(self):
        config = _aws_config([
            {"name": "no-enc", "public_access": False, "encryption": "none",
             "versioning": True, "logging": True}
        ])
        findings = StorageAnalyzer(config, "AWS").analyze()
        enc = [f for f in findings if "not encrypted" in f.title]
        assert len(enc) >= 1
        assert enc[0].severity == Severity.HIGH

    def test_detects_missing_versioning(self):
        config = _aws_config([
            {"name": "no-version", "public_access": False, "encryption": "AES256",
             "versioning": False, "logging": True}
        ])
        findings = StorageAnalyzer(config, "AWS").analyze()
        ver = [f for f in findings if "versioning" in f.title]
        assert len(ver) >= 1
        assert ver[0].severity == Severity.LOW

    def test_detects_missing_logging(self):
        config = _aws_config([
            {"name": "no-log", "public_access": False, "encryption": "AES256",
             "versioning": True, "logging": False}
        ])
        findings = StorageAnalyzer(config, "AWS").analyze()
        log = [f for f in findings if "logging" in f.title]
        assert len(log) >= 1
        assert log[0].severity == Severity.MEDIUM

    def test_clean_bucket_no_critical(self):
        config = _aws_config([
            {"name": "secure-bucket", "public_access": False, "block_public_acls": True,
             "block_public_policy": True, "encryption": "aws:kms", "versioning": True,
             "logging": True, "bucket_policy": {"public_read": False}}
        ])
        findings = StorageAnalyzer(config, "AWS").analyze()
        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0

    def test_multiple_buckets_all_issues_detected(self):
        config = _aws_config([
            {"name": "pub1", "public_access": True,  "encryption": "none",  "versioning": False, "logging": False},
            {"name": "pub2", "public_access": True,  "encryption": "AES256","versioning": True,  "logging": True},
            {"name": "ok",   "public_access": False, "encryption": "AES256","versioning": True,  "logging": True},
        ])
        findings = StorageAnalyzer(config, "AWS").analyze()
        public   = [f for f in findings if "publicly accessible" in f.title]
        assert len(public) == 2

    # --- Azure Storage ---

    def test_azure_public_blob_access(self):
        config = _azure_config([
            {"name": "pubstorage", "public_access": True, "allow_blob_public_access": True,
             "https_only": True, "encryption_at_rest": True, "encryption_key_source": "Microsoft.Storage",
             "minimum_tls_version": "TLS1_2", "soft_delete_enabled": True,
             "versioning_enabled": True, "logging_enabled": True,
             "network_rules": {"default_action": "Allow"},
             "containers": []}
        ])
        findings = StorageAnalyzer(config, "Azure").analyze()
        public = [f for f in findings if "publicly accessible" in f.title]
        assert len(public) >= 1
        assert public[0].severity == Severity.CRITICAL

    def test_azure_http_only_disabled(self):
        config = _azure_config([
            {"name": "http-storage", "public_access": False, "allow_blob_public_access": False,
             "https_only": False, "encryption_at_rest": True, "encryption_key_source": "Microsoft.Storage",
             "minimum_tls_version": "TLS1_2", "soft_delete_enabled": True,
             "versioning_enabled": True, "logging_enabled": True,
             "network_rules": {"default_action": "Deny"},
             "containers": []}
        ])
        findings = StorageAnalyzer(config, "Azure").analyze()
        https = [f for f in findings if "HTTP" in f.title or "HTTPS" in f.title]
        assert len(https) >= 1

    def test_azure_deprecated_tls(self):
        config = _azure_config([
            {"name": "oldtls", "public_access": False, "allow_blob_public_access": False,
             "https_only": True, "encryption_at_rest": True, "encryption_key_source": "Microsoft.Storage",
             "minimum_tls_version": "TLS1_0", "soft_delete_enabled": True,
             "versioning_enabled": True, "logging_enabled": True,
             "network_rules": {"default_action": "Deny"},
             "containers": []}
        ])
        findings = StorageAnalyzer(config, "Azure").analyze()
        tls = [f for f in findings if "TLS" in f.title or "deprecated" in f.title.lower()]
        assert len(tls) >= 1

    def test_azure_public_container(self):
        config = _azure_config([
            {"name": "stor", "public_access": False, "allow_blob_public_access": False,
             "https_only": True, "encryption_at_rest": True, "encryption_key_source": "Microsoft.Storage",
             "minimum_tls_version": "TLS1_2", "soft_delete_enabled": True,
             "versioning_enabled": True, "logging_enabled": True,
             "network_rules": {"default_action": "Deny"},
             "containers": [
                 {"name": "pub-container", "access_level": "Container"},
                 {"name": "priv-container", "access_level": "Private"},
             ]}
        ])
        findings = StorageAnalyzer(config, "Azure").analyze()
        container = [f for f in findings if "pub-container" in f.title]
        assert len(container) >= 1
        assert container[0].severity == Severity.CRITICAL

    # --- GCP Cloud Storage ---

    def test_gcp_public_bucket(self):
        config = _gcp_config([
            {"name": "public-gcs", "public_access": True, "iam_allUsers": True,
             "uniform_bucket_access": True, "encryption": "Google-managed",
             "versioning": True, "logging": True}
        ])
        findings = StorageAnalyzer(config, "GCP").analyze()
        public = [f for f in findings if "publicly accessible" in f.title]
        assert len(public) >= 1
        assert public[0].severity == Severity.CRITICAL

    def test_gcp_missing_uniform_bucket_access(self):
        config = _gcp_config([
            {"name": "no-uba", "public_access": False, "iam_allUsers": False,
             "uniform_bucket_access": False, "encryption": "Google-managed",
             "versioning": True, "logging": True}
        ])
        findings = StorageAnalyzer(config, "GCP").analyze()
        uba = [f for f in findings if "uniform" in f.title.lower()]
        assert len(uba) >= 1
