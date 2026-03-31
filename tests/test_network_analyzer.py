"""Tests for network security analyzer."""

import pytest
from cloudhunter.analyzers.network_analyzer import NetworkAnalyzer
from cloudhunter.utils import Severity


def _aws_config(security_groups, vpc=None):
    cfg = {"provider": "AWS", "security_groups": security_groups}
    if vpc:
        cfg["vpc"] = vpc
    return cfg


def _gcp_config(firewalls):
    return {"provider": "GCP", "vpc_firewalls": firewalls}


def _azure_config(nsgs):
    return {"provider": "Azure", "network_security_groups": nsgs}


class TestNetworkAnalyzer:

    # --- AWS Security Groups ---

    def test_detects_ssh_open_to_internet(self):
        config = _aws_config([{
            "id": "sg-001", "name": "web",
            "inbound_rules": [{"port": 22, "protocol": "tcp", "source": "0.0.0.0/0"}],
            "outbound_rules": [],
        }])
        findings = NetworkAnalyzer(config, "AWS").analyze()
        ssh = [f for f in findings if "22" in f.title and "SSH" in f.title]
        assert len(ssh) >= 1
        assert ssh[0].severity == Severity.CRITICAL

    def test_detects_rdp_open_to_internet(self):
        config = _aws_config([{
            "id": "sg-002", "name": "admin",
            "inbound_rules": [{"port": 3389, "protocol": "tcp", "source": "0.0.0.0/0"}],
            "outbound_rules": [],
        }])
        findings = NetworkAnalyzer(config, "AWS").analyze()
        rdp = [f for f in findings if "3389" in f.title and "RDP" in f.title]
        assert len(rdp) >= 1
        assert rdp[0].severity == Severity.CRITICAL

    def test_detects_mysql_open_to_internet(self):
        config = _aws_config([{
            "id": "sg-003", "name": "db",
            "inbound_rules": [{"port": 3306, "protocol": "tcp", "source": "0.0.0.0/0"}],
            "outbound_rules": [],
        }])
        findings = NetworkAnalyzer(config, "AWS").analyze()
        mysql = [f for f in findings if "3306" in f.title]
        assert len(mysql) >= 1
        assert mysql[0].severity == Severity.HIGH

    def test_detects_postgres_open_to_internet(self):
        config = _aws_config([{
            "id": "sg-004", "name": "db2",
            "inbound_rules": [{"port": 5432, "protocol": "tcp", "source": "0.0.0.0/0"}],
            "outbound_rules": [],
        }])
        findings = NetworkAnalyzer(config, "AWS").analyze()
        pg = [f for f in findings if "5432" in f.title]
        assert len(pg) >= 1

    def test_no_finding_when_ssh_restricted(self):
        config = _aws_config([{
            "id": "sg-005", "name": "restricted",
            "inbound_rules": [{"port": 22, "protocol": "tcp", "source": "10.0.0.0/8"}],
            "outbound_rules": [],
        }])
        findings = NetworkAnalyzer(config, "AWS").analyze()
        ssh = [f for f in findings if "22" in f.title]
        assert len(ssh) == 0

    def test_http_https_allowed(self):
        """HTTP/HTTPS open to internet should NOT trigger critical findings."""
        config = _aws_config([{
            "id": "sg-006", "name": "web",
            "inbound_rules": [
                {"port": 80,  "protocol": "tcp", "source": "0.0.0.0/0"},
                {"port": 443, "protocol": "tcp", "source": "0.0.0.0/0"},
            ],
            "outbound_rules": [],
        }])
        findings = NetworkAnalyzer(config, "AWS").analyze()
        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        # 80 and 443 are not in RISKY_PORT_MAP as critical
        assert len(critical) == 0

    def test_detects_docker_api_exposed(self):
        config = _aws_config([{
            "id": "sg-007", "name": "docker",
            "inbound_rules": [{"port": 2375, "protocol": "tcp", "source": "0.0.0.0/0"}],
            "outbound_rules": [],
        }])
        findings = NetworkAnalyzer(config, "AWS").analyze()
        docker = [f for f in findings if "2375" in f.title]
        assert len(docker) >= 1
        assert docker[0].severity == Severity.CRITICAL

    def test_detects_vpc_flow_logs_disabled(self):
        config = _aws_config([], vpc={"id": "vpc-001", "flow_logs_enabled": False, "default_security_group_open": False})
        findings = NetworkAnalyzer(config, "AWS").analyze()
        flow = [f for f in findings if "flow log" in f.title.lower()]
        assert len(flow) >= 1

    def test_detects_default_sg_open(self):
        config = _aws_config([], vpc={"id": "vpc-001", "flow_logs_enabled": True, "default_security_group_open": True})
        findings = NetworkAnalyzer(config, "AWS").analyze()
        default_sg = [f for f in findings if "default" in f.title.lower() and "security group" in f.title.lower()]
        assert len(default_sg) >= 1

    # --- GCP Firewall Rules ---

    def test_gcp_ssh_open_to_internet(self):
        config = _gcp_config([{
            "name": "allow-ssh",
            "direction": "INGRESS",
            "source_ranges": ["0.0.0.0/0"],
            "allowed": [{"protocol": "tcp", "ports": ["22"]}],
            "disabled": False,
        }])
        findings = NetworkAnalyzer(config, "GCP").analyze()
        ssh = [f for f in findings if "22" in f.title]
        assert len(ssh) >= 1
        assert ssh[0].severity == Severity.CRITICAL

    def test_gcp_rdp_open_to_internet(self):
        config = _gcp_config([{
            "name": "allow-rdp",
            "direction": "INGRESS",
            "source_ranges": ["0.0.0.0/0"],
            "allowed": [{"protocol": "tcp", "ports": ["3389"]}],
            "disabled": False,
        }])
        findings = NetworkAnalyzer(config, "GCP").analyze()
        rdp = [f for f in findings if "3389" in f.title]
        assert len(rdp) >= 1

    def test_gcp_egress_rules_not_flagged(self):
        """EGRESS rules should not trigger ingress-related findings."""
        config = _gcp_config([{
            "name": "allow-egress",
            "direction": "EGRESS",
            "destination_ranges": ["0.0.0.0/0"],
            "allowed": [{"protocol": "all"}],
            "disabled": False,
        }])
        findings = NetworkAnalyzer(config, "GCP").analyze()
        # No inbound findings expected
        assert len(findings) == 0

    # --- Azure NSG ---

    def test_azure_ssh_rdp_open_to_internet(self):
        config = _azure_config([{
            "name": "nsg-web",
            "inbound_rules": [
                {"name": "ssh", "priority": 100, "protocol": "TCP",
                 "source_port": "*", "dest_port": "22", "source_address": "*", "action": "Allow"},
                {"name": "rdp", "priority": 110, "protocol": "TCP",
                 "source_port": "*", "dest_port": "3389", "source_address": "*", "action": "Allow"},
            ],
            "outbound_rules": [],
        }])
        findings = NetworkAnalyzer(config, "Azure").analyze()
        ssh = [f for f in findings if "22" in f.title]
        rdp = [f for f in findings if "3389" in f.title]
        assert len(ssh) >= 1
        assert len(rdp) >= 1
