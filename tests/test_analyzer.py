"""Unit tests for the rule-based risk assessment engine."""

from __future__ import annotations

import pytest

from analyzer import analyze_scan_results, assess_service


@pytest.mark.parametrize(
    "port, service, expected_risk",
    [
        (21, "ftp", "High"),
        (23, "telnet", "High"),
        (445, "microsoft-ds", "High"),
        (3389, "ms-wbt-server", "Medium"),
        (3306, "mysql", "Medium"),
        (5432, "postgresql", "Medium"),
        (22, "ssh", "Low"),
        (80, "http", "Medium"),
        (443, "https", "Low"),
    ],
)
def test_known_port_risk_classifications(port: int, service: str, expected_risk: str) -> None:
    finding = assess_service(
        {"port": port, "protocol": "tcp", "service": service, "version": "Unknown"}
    )
    assert finding["risk_level"] == expected_risk
    assert finding["reason"]
    assert finding["recommendation"]


def test_unknown_service_is_informational() -> None:
    finding = assess_service(
        {"port": 55555, "protocol": "tcp", "service": "unknown", "version": "Unknown"}
    )
    assert finding["risk_level"] == "Informational"
    assert finding["service"] == "Unknown"
    assert "not proof of a vulnerability" in finding["reason"].lower()


def test_service_on_non_standard_port_uses_service_rule() -> None:
    finding = assess_service(
        {"port": 2222, "protocol": "tcp", "service": "ssh", "version": "OpenSSH 9.6"}
    )
    assert finding["risk_level"] == "Low"
    assert finding["service"] == "SSH"


def test_critical_requires_confirmed_version_evidence() -> None:
    # Standard FTP without backdoored version is High, not Critical.
    normal_ftp = assess_service(
        {"port": 21, "protocol": "tcp", "service": "ftp", "version": "vsftpd 3.0.5"}
    )
    assert normal_ftp["risk_level"] == "High"

    # Confirmed backdoored version escalates to Critical.
    backdoored_ftp = assess_service(
        {"port": 21, "protocol": "tcp", "service": "ftp", "version": "vsftpd 2.3.4"}
    )
    assert backdoored_ftp["risk_level"] == "Critical"
    assert "CVE-2011-2523" in backdoored_ftp["reason"]


def test_analyze_scan_results_summary_and_sorting() -> None:
    scan_data = {
        "target": "127.0.0.1",
        "host_status": "up",
        "scan_time": "2026-12-03 12:00:00 UTC",
        "nmap_version": "7.98",
        "open_ports": [
            {"port": 9999, "protocol": "tcp", "service": "custom", "version": "Unknown"},
            {"port": 22, "protocol": "tcp", "service": "ssh", "version": "OpenSSH 9.6"},
            {"port": 23, "protocol": "tcp", "service": "telnet", "version": "Linux telnetd"},
            {"port": 80, "protocol": "tcp", "service": "http", "version": "nginx 1.24"},
        ],
    }

    assessment = analyze_scan_results(scan_data)
    assert assessment["total_open_ports"] == 4
    assert assessment["risk_summary"] == {
        "Critical": 0,
        "High": 1,
        "Medium": 1,
        "Low": 1,
        "Informational": 1,
    }
    # Findings should be sorted from highest severity to lowest.
    risk_order = [item["risk_level"] for item in assessment["findings"]]
    assert risk_order == ["High", "Medium", "Low", "Informational"]

