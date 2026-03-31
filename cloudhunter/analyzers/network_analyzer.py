"""Network security analyzer — checks security groups, NSGs, and GCP firewall rules."""

from __future__ import annotations

from typing import Any, Dict, Generator, List, Optional, Set, Tuple

from cloudhunter.utils import Finding, Severity


# Ports that should never be open to 0.0.0.0/0
RISKY_PORT_MAP: Dict[int, Tuple[str, Severity]] = {
    22:   ("SSH",           Severity.CRITICAL),
    23:   ("Telnet",        Severity.CRITICAL),
    3389: ("RDP",           Severity.CRITICAL),
    3306: ("MySQL",         Severity.HIGH),
    5432: ("PostgreSQL",    Severity.HIGH),
    1433: ("MSSQL",         Severity.HIGH),
    1521: ("Oracle DB",     Severity.HIGH),
    27017: ("MongoDB",      Severity.HIGH),
    6379: ("Redis",         Severity.HIGH),
    9200: ("Elasticsearch", Severity.HIGH),
    2181: ("ZooKeeper",     Severity.MEDIUM),
    5601: ("Kibana",        Severity.MEDIUM),
    8080: ("HTTP Alt",      Severity.LOW),
    8443: ("HTTPS Alt",     Severity.LOW),
    5984: ("CouchDB",       Severity.HIGH),
    11211: ("Memcached",    Severity.HIGH),
    2375: ("Docker API",    Severity.CRITICAL),
    2376: ("Docker TLS",    Severity.HIGH),
    6443: ("Kubernetes API",Severity.CRITICAL),
    10250: ("Kubelet",      Severity.CRITICAL),
}

INTERNET_CIDRS: Set[str] = {"0.0.0.0/0", "::/0", "*"}


class NetworkAnalyzer:
    """Analyzes network security configurations across cloud providers."""

    NETWORK_KEYS = {
        "AWS":   "security_groups",
        "Azure": "network_security_groups",
        "GCP":   "vpc_firewalls",
    }

    def __init__(self, config: Dict[str, Any], provider: str) -> None:
        self.config   = config
        self.provider = provider

    def analyze(self) -> List[Finding]:
        findings: List[Finding] = []
        key = self.NETWORK_KEYS.get(self.provider, "")
        groups = self.config.get(key, [])

        for group in groups:
            findings.extend(self._check_group(group))

        findings.extend(self._check_vpc_settings())
        return findings

    # ------------------------------------------------------------------

    def _check_group(self, group: Dict[str, Any]) -> Generator[Finding, None, None]:
        name = group.get("name") or group.get("id", "unknown")

        if self.provider in ("AWS", "Azure"):
            rules = group.get("inbound_rules", [])
        else:
            # GCP — only check INGRESS rules
            if group.get("direction") != "INGRESS":
                return
            rules = group.get("allowed", [])
            # Wrap GCP rules to match standard format
            rules = self._normalize_gcp_rules(group)

        for rule in rules:
            yield from self._check_rule(rule, name, group)

        # Check for completely unrestricted egress (risk but lower priority)
        if self.provider == "AWS":
            for rule in group.get("outbound_rules", []):
                if (rule.get("destination") in INTERNET_CIDRS and
                        rule.get("port") == -1 and rule.get("protocol") == "-1"):
                    # Note: this is common/default — only flag at LOW
                    pass  # We note it but don't create noise; it's expected

    def _normalize_gcp_rules(self, firewall: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Convert GCP firewall rule format to a standard format."""
        src_ranges = firewall.get("source_ranges", [])
        rules = []
        for allowed in firewall.get("allowed", []):
            proto = allowed.get("protocol", "all")
            ports = allowed.get("ports", [])
            if not ports:
                # All ports
                rules.append({
                    "port": -1,
                    "protocol": proto,
                    "source": src_ranges[0] if src_ranges else "unknown",
                    "all_ports": True,
                })
            else:
                for port_spec in ports:
                    # port_spec may be "22" or "8000-9000"
                    if "-" in str(port_spec):
                        start, end = str(port_spec).split("-", 1)
                        rules.append({
                            "port": int(start),
                            "port_end": int(end),
                            "protocol": proto,
                            "source": src_ranges[0] if src_ranges else "unknown",
                        })
                    else:
                        rules.append({
                            "port": int(port_spec),
                            "protocol": proto,
                            "source": src_ranges[0] if src_ranges else "unknown",
                        })
        return rules

    def _check_rule(
        self,
        rule: Dict[str, Any],
        group_name: str,
        group: Dict[str, Any],
    ) -> Generator[Finding, None, None]:
        source = (
            rule.get("source")
            or rule.get("source_address")
            or rule.get("source_address_prefix", "")
        )

        if source not in INTERNET_CIDRS:
            return  # Not internet-facing — skip

        port     = rule.get("port", -1)
        dest_port = rule.get("dest_port")  # Azure format
        if dest_port is not None:
            try:
                port = int(dest_port)
            except (ValueError, TypeError):
                port = -1

        protocol = rule.get("protocol", "tcp")

        # All-port all-protocol rule
        if rule.get("all_ports") or port == -1:
            yield Finding(
                check_id    = f"{self.provider}-NET-ALL-OPEN-{group_name[:20]}",
                title       = f"Security rule in '{group_name}' allows all traffic from the internet",
                severity    = Severity.CRITICAL,
                description = (
                    f"Rule in '{group_name}' allows all ports/protocols from 0.0.0.0/0. "
                    "This exposes every service on associated resources to the internet."
                ),
                resource    = f"SecurityGroup/{group_name}",
                provider    = self.provider,
                category    = "Network",
                remediation = (
                    "Remove this rule immediately. Define explicit allow rules for only needed ports. "
                    "Restrict sources to known IP ranges."
                ),
                references  = ["CIS AWS 5.2", "CIS GCP 3.7"],
                compliance  = {
                    "CIS_AWS": ["5.2"],
                    "NIST_800_53": ["SC-7"],
                    "SOC2": ["CC6.6"],
                },
                risk_score  = 10,
                exploitability = 10,
            )
            return

        # Check specific risky ports
        if port in RISKY_PORT_MAP:
            svc_name, severity = RISKY_PORT_MAP[port]
            yield Finding(
                check_id    = f"{self.provider}-NET-{port}-{group_name[:20]}",
                title       = f"Port {port} ({svc_name}) open to 0.0.0.0/0 in '{group_name}'",
                severity    = severity,
                description = (
                    f"Security group/NSG/firewall '{group_name}' allows inbound {protocol.upper()} "
                    f"port {port} ({svc_name}) from 0.0.0.0/0. "
                    f"This exposes {svc_name} to brute force, exploit, or scanning by the entire internet."
                ),
                resource    = f"SecurityGroup/{group_name}/Port/{port}",
                provider    = self.provider,
                category    = "Network",
                remediation = (
                    f"Restrict port {port} ({svc_name}) source to specific trusted IP ranges. "
                    "Consider using a bastion host / VPN for admin protocols. "
                    "For databases: never expose directly to the internet."
                ),
                references  = [
                    "CIS AWS 5.2",
                    "CIS Azure 6.2",
                    "CIS GCP 3.6",
                ],
                compliance  = {
                    "CIS_AWS":   ["5.2"],
                    "CIS_Azure": ["6.2"],
                    "CIS_GCP":   ["3.6"],
                    "NIST_800_53": ["SC-7"],
                    "SOC2": ["CC6.6"],
                },
                risk_score  = severity.score,
                exploitability = 8 if severity == Severity.CRITICAL else 6,
                extra = {"port": port, "service": svc_name, "source": source},
            )

    def _check_vpc_settings(self) -> List[Finding]:
        findings = []
        vpc = self.config.get("vpc", {})
        if not vpc:
            return findings

        if not vpc.get("flow_logs_enabled", True):
            findings.append(Finding(
                check_id    = "AWS-NET-FLOWLOGS",
                title       = "VPC flow logs are not enabled",
                severity    = Severity.MEDIUM,
                description = (
                    "VPC flow logs are disabled. Without flow logs, network traffic to and from "
                    "your VPC cannot be monitored or analyzed for anomalies."
                ),
                resource    = f"VPC/{vpc.get('id','unknown')}",
                provider    = self.provider,
                category    = "Logging",
                remediation = "Enable VPC flow logs on all VPCs. Send to CloudWatch Logs or S3.",
                references  = ["CIS AWS 3.9"],
                compliance  = {"CIS_AWS": ["3.9"], "NIST_800_53": ["AU-12", "SI-4"]},
                risk_score  = 4,
                exploitability = 2,
            ))

        if vpc.get("default_security_group_open", False):
            findings.append(Finding(
                check_id    = "AWS-NET-DEFAULT-SG",
                title       = "Default VPC security group allows all inbound/outbound traffic",
                severity    = Severity.HIGH,
                description = (
                    "The default VPC security group has unrestricted rules. "
                    "Newly launched resources without explicit SG assignment inherit these open rules."
                ),
                resource    = f"VPC/{vpc.get('id','unknown')}/DefaultSG",
                provider    = self.provider,
                category    = "Network",
                remediation = (
                    "Remove all inbound and outbound rules from the default security group. "
                    "Never use the default SG for resources — always assign dedicated, minimal SGs."
                ),
                references  = ["CIS AWS 5.4"],
                compliance  = {"CIS_AWS": ["5.4"], "NIST_800_53": ["SC-7"]},
                risk_score  = 7,
                exploitability = 5,
            ))

        return findings
