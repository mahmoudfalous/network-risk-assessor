"""Unit tests for HTML and JSON report generation."""

from __future__ import annotations

import json
from pathlib import Path

from analyzer import analyze_scan_results
from reporter import export_html_report, export_json_report, render_html_report


def _sample_assessment() -> dict:
    scan_data = {
        "target": "127.0.0.1",
        "host_status": "up",
        "scan_time": "2026-12-03 15:00:00 UTC",
        "nmap_version": "7.98",
        "open_ports": [
            {"port": 21, "protocol": "tcp", "service": "ftp", "version": "vsftpd 3.0.5"},
            {"port": 22, "protocol": "tcp", "service": "ssh", "version": "OpenSSH 9.6p1"},
        ],
    }
    return analyze_scan_results(scan_data)


def test_export_json_report(tmp_path: Path) -> None:
    assessment = _sample_assessment()
    out_file = tmp_path / "report.json"

    saved_path = export_json_report(assessment, str(out_file))
    assert saved_path == out_file
    assert out_file.exists()

    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["target"] == "127.0.0.1"
    assert data["scan_metadata"]["total_open_ports"] == 2
    assert data["risk_summary"]["High"] == 1
    assert data["risk_summary"]["Low"] == 1
    assert len(data["findings"]) == 2
    assert data["findings"][0]["port"] == 21
    assert data["findings"][0]["risk_level"] == "High"
    assert data["findings"][0]["recommendation"]


def test_export_html_report(tmp_path: Path) -> None:
    assessment = _sample_assessment()
    out_file = tmp_path / "report.html"

    saved_path = export_html_report(assessment, str(out_file))
    assert saved_path == out_file
    assert out_file.exists()

    html_content = out_file.read_text(encoding="utf-8")
    assert "Mini Vulnerability Assessment Tool" in html_content
    assert "127.0.0.1" in html_content
    assert "vsftpd 3.0.5" in html_content
    assert "High" in html_content
    assert "Replace FTP with SFTP or FTPS" in html_content


def test_render_html_report_handles_no_open_ports() -> None:
    empty_assessment = analyze_scan_results(
        {
            "target": "127.0.0.1",
            "host_status": "up",
            "scan_time": "2026-12-03 15:00:00 UTC",
            "nmap_version": "7.98",
            "open_ports": [],
        }
    )
    html_content = render_html_report(empty_assessment)
    assert "No open ports were detected" in html_content

