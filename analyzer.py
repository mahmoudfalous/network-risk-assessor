"""Rule-based security risk assessment engine for discovered open ports."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple


# Ordered severity levels used for summaries and sorting.
RISK_LEVELS: Tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Informational")

RISK_PRIORITY: Dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}


# Easy-to-read port-based assessment rules.
# Each entry maps a well-known port number to its baseline risk level, reason, and recommendation.
PORT_RULES: Dict[int, Dict[str, str]] = {
    21: {
        "display_service": "FTP",
        "risk_level": "High",
        "reason": "Traditional FTP may transmit credentials without encryption.",
        "recommendation": "Replace FTP with SFTP or FTPS and restrict unnecessary network access.",
    },
    23: {
        "display_service": "Telnet",
        "risk_level": "High",
        "reason": "Telnet transmits information without encryption.",
        "recommendation": "Disable Telnet and use SSH for encrypted remote administration.",
    },
    445: {
        "display_service": "SMB",
        "risk_level": "High",
        "reason": "Exposed SMB increases the network attack surface.",
        "recommendation": "Block SMB from untrusted networks, disable SMBv1, and enforce SMB signing.",
    },
    3389: {
        "display_service": "RDP",
        "risk_level": "Medium",
        "reason": "Exposed remote desktop services may increase unauthorized access risk.",
        "recommendation": "Restrict RDP behind a VPN or firewall, enable Network Level Authentication (NLA), and enforce MFA.",
    },
    3306: {
        "display_service": "MySQL",
        "risk_level": "Medium",
        "reason": "Database services should not normally be publicly accessible.",
        "recommendation": "Bind MySQL to localhost or an internal subnet and restrict access with firewall rules.",
    },
    5432: {
        "display_service": "PostgreSQL",
        "risk_level": "Medium",
        "reason": "Exposed database services require restricted network access.",
        "recommendation": "Limit PostgreSQL listening addresses, enforce TLS, and restrict access via pg_hba.conf and firewall rules.",
    },
    22: {
        "display_service": "SSH",
        "risk_level": "Low",
        "reason": "Encrypted remote access, but configuration still requires review.",
        "recommendation": "Disable root login, prefer SSH key authentication over passwords, and keep OpenSSH updated.",
    },
    80: {
        "display_service": "HTTP",
        "risk_level": "Medium",
        "reason": "HTTP does not encrypt transmitted information.",
        "recommendation": "Redirect HTTP traffic to HTTPS with a valid TLS certificate and HSTS enabled.",
    },
    443: {
        "display_service": "HTTPS",
        "risk_level": "Low",
        "reason": "Encryption is provided, but TLS configuration requires review.",
        "recommendation": "Ensure TLS 1.2/1.3 is enforced, disable weak ciphers, and keep certificates up to date.",
    },
}


# Service-name fallback rules when a known service runs on a non-standard port.
SERVICE_NAME_RULES: Dict[str, int] = {
    "ftp": 21,
    "telnet": 23,
    "microsoft-ds": 445,
    "netbios-ssn": 445,
    "smb": 445,
    "ms-wbt-server": 3389,
    "rdp": 3389,
    "mysql": 3306,
    "postgresql": 5432,
    "ssh": 22,
    "http": 80,
    "https": 443,
    "ssl/http": 443,
}


# Version-specific checks where strong evidence indicates a well-known critical or outdated service.
# Critical is ONLY assigned when reliable version evidence confirms a serious issue.
VERSION_EVIDENCE_RULES: List[Dict[str, Any]] = [
    {
        "pattern": re.compile(r"vsftpd\s+2\.3\.4\b", re.IGNORECASE),
        "risk_level": "Critical",
        "reason": "Detected vsftpd 2.3.4, a famously backdoored FTP release (CVE-2011-2523).",
        "recommendation": "Immediately upgrade vsftpd to a supported version or replace FTP with SFTP.",
    },
    {
        "pattern": re.compile(r"openssh\s+[1-6]\.", re.IGNORECASE),
        "risk_level": "High",
        "reason": "Detected a legacy OpenSSH version (< 7.0) that is no longer supported and lacks modern security hardening.",
        "recommendation": "Upgrade OpenSSH to a currently supported release and review sshd_config.",
    },
    {
        "pattern": re.compile(r"apache\s+httpd\s+2\.2\.", re.IGNORECASE),
        "risk_level": "High",
        "reason": "Detected Apache HTTP Server 2.2.x, which has reached End-of-Life and no longer receives security patches.",
        "recommendation": "Upgrade to a supported Apache HTTP Server 2.4.x release and enforce HTTPS.",
    },
    {
        "pattern": re.compile(r"samba\s+3\.[0-5]\.", re.IGNORECASE),
        "risk_level": "High",
        "reason": "Detected an outdated Samba 3.x version with known historical security risks.",
        "recommendation": "Upgrade Samba to a supported version and restrict SMB access to trusted internal networks.",
    },
]


def _check_version_evidence(version_text: str) -> Optional[Dict[str, str]]:
    """Inspect detected service version text for reliable high/critical evidence."""
    if not version_text or version_text.strip().lower() == "unknown":
        return None

    for rule in VERSION_EVIDENCE_RULES:
        if rule["pattern"].search(version_text):
            return {
                "risk_level": rule["risk_level"],
                "reason": rule["reason"],
                "recommendation": rule["recommendation"],
            }
    return None


def assess_service(port_info: Dict[str, Any]) -> Dict[str, Any]:
    """Assess a single discovered open port and assign a risk level and explanation.

    Args:
        port_info: Dictionary containing port, protocol, service, and version.

    Returns:
        Enriched finding dictionary with risk_level, reason, and recommendation.
    """
    port = int(port_info.get("port", 0))
    protocol = str(port_info.get("protocol", "tcp")).lower()
    raw_service = str(port_info.get("service", "unknown")).strip() or "unknown"
    version = str(port_info.get("version", "Unknown")).strip() or "Unknown"

    # 1. Look up baseline rule by port first, then by service name.
    rule = PORT_RULES.get(port)
    if rule is None:
        mapped_port = SERVICE_NAME_RULES.get(raw_service.lower())
        if mapped_port is not None:
            rule = PORT_RULES[mapped_port]

    if rule is not None:
        display_service = rule["display_service"]
        risk_level = rule["risk_level"]
        reason = rule["reason"]
        recommendation = rule["recommendation"]
    else:
        display_service = raw_service if raw_service.lower() != "unknown" else "Unknown"
        risk_level = "Informational"
        reason = (
            f"Open port {port}/{protocol} ({display_service}) was detected. "
            "An open port alone is not proof of a vulnerability, but unnecessary services should be reviewed."
        )
        recommendation = (
            "Verify whether this service is required. If unused, disable it or restrict access with a firewall."
        )

    # 2. Consider reliable version evidence when available.
    version_match = _check_version_evidence(version)
    if version_match is not None:
        # Escalate only if the version evidence is at least as severe as the baseline rule.
        if RISK_PRIORITY[version_match["risk_level"]] <= RISK_PRIORITY[risk_level]:
            risk_level = version_match["risk_level"]
            reason = f"{version_match['reason']} {reason}"
            recommendation = version_match["recommendation"]

    return {
        "port": port,
        "protocol": protocol,
        "service": display_service,
        "detected_service": raw_service,
        "version": version,
        "risk_level": risk_level,
        "reason": reason,
        "recommendation": recommendation,
    }


def analyze_scan_results(scan_data: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze all open ports from a scan and compute risk summary statistics.

    Args:
        scan_data: Parsed scan dictionary returned by scanner.parse_nmap_xml().

    Returns:
        Complete assessment dictionary ready for the GUI and report exporters.
    """
    open_ports = scan_data.get("open_ports", [])
    findings = [assess_service(port_info) for port_info in open_ports]

    # Sort findings by severity first, then by port number.
    findings.sort(key=lambda item: (RISK_PRIORITY.get(item["risk_level"], 99), item["port"]))

    summary_counts: Dict[str, int] = {level: 0 for level in RISK_LEVELS}
    for finding in findings:
        level = finding["risk_level"]
        if level in summary_counts:
            summary_counts[level] += 1

    return {
        "application": "Mini Vulnerability Assessment Tool",
        "target": scan_data.get("target", "Unknown"),
        "scan_time": scan_data.get("scan_time", ""),
        "status": "Completed",
        "host_status": scan_data.get("host_status", "unknown"),
        "nmap_version": scan_data.get("nmap_version", ""),
        "total_open_ports": len(findings),
        "risk_summary": summary_counts,
        "findings": findings,
    }

