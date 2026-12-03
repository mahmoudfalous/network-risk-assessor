"""HTML and JSON security assessment report generator."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict


class ReportError(Exception):
    """Raised when a report cannot be generated or saved."""


RISK_COLORS: Dict[str, str] = {
    "Critical": "#8B0000",
    "High": "#D32F2F",
    "Medium": "#EF6C00",
    "Low": "#2E7D32",
    "Informational": "#616161",
}


def build_json_report_dict(assessment: Dict[str, Any]) -> Dict[str, Any]:
    """Build a clean, reusable JSON-serializable report structure."""
    return {
        "application": assessment.get("application", "Mini Vulnerability Assessment Tool"),
        "target": assessment.get("target", "Unknown"),
        "scan_metadata": {
            "scan_time": assessment.get("scan_time", ""),
            "status": assessment.get("status", "Completed"),
            "host_status": assessment.get("host_status", "unknown"),
            "nmap_version": assessment.get("nmap_version", ""),
            "total_open_ports": assessment.get("total_open_ports", 0),
        },
        "risk_summary": assessment.get(
            "risk_summary",
            {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
        ),
        "findings": [
            {
                "port": finding.get("port"),
                "protocol": finding.get("protocol", "tcp"),
                "service": finding.get("service", "Unknown"),
                "version": finding.get("version", "Unknown"),
                "risk_level": finding.get("risk_level", "Informational"),
                "reason": finding.get("reason", ""),
                "recommendation": finding.get("recommendation", ""),
            }
            for finding in assessment.get("findings", [])
        ],
    }


def export_json_report(assessment: Dict[str, Any], output_path: str) -> Path:
    """Write the assessment report to a formatted JSON file."""
    target_path = Path(output_path)
    report_payload = build_json_report_dict(assessment)

    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(
            json.dumps(report_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise ReportError(f"Could not save JSON report to '{target_path}': {exc}") from exc

    return target_path


def render_html_report(assessment: Dict[str, Any]) -> str:
    """Render a self-contained, color-coded HTML security assessment report."""
    app_name = html.escape(str(assessment.get("application", "Mini Vulnerability Assessment Tool")))
    target = html.escape(str(assessment.get("target", "Unknown")))
    scan_time = html.escape(str(assessment.get("scan_time", "N/A")))
    status = html.escape(str(assessment.get("status", "Completed")))
    total_open = int(assessment.get("total_open_ports", 0))
    summary = assessment.get("risk_summary", {})
    findings = assessment.get("findings", [])

    def count_of(level: str) -> int:
        return int(summary.get(level, 0))

    if findings:
        table_rows = []
        recommendation_items = []
        for item in findings:
            port = html.escape(str(item.get("port", "")))
            protocol = html.escape(str(item.get("protocol", "tcp")))
            service = html.escape(str(item.get("service", "Unknown")))
            version = html.escape(str(item.get("version", "Unknown")))
            risk_level = str(item.get("risk_level", "Informational"))
            safe_risk = html.escape(risk_level)
            badge_color = RISK_COLORS.get(risk_level, "#616161")
            reason = html.escape(str(item.get("reason", "")))
            recommendation = html.escape(str(item.get("recommendation", "")))

            table_rows.append(
                f"""
                <tr>
                    <td>{port}</td>
                    <td>{protocol}</td>
                    <td>{service}</td>
                    <td>{version}</td>
                    <td><span class="badge" style="background-color: {badge_color};">{safe_risk}</span></td>
                    <td>{reason}</td>
                </tr>
                """
            )
            recommendation_items.append(
                f"""
                <div class="rec-card" style="border-left-color: {badge_color};">
                    <div class="rec-header">
                        <strong>Port {port}/{protocol} &mdash; {service}</strong>
                        <span class="badge" style="background-color: {badge_color};">{safe_risk}</span>
                    </div>
                    <p><strong>Version:</strong> {version}</p>
                    <p><strong>Reason:</strong> {reason}</p>
                    <p><strong>Recommendation:</strong> {recommendation}</p>
                </div>
                """
            )
        rows_html = "\n".join(table_rows)
        recs_html = "\n".join(recommendation_items)
    else:
        rows_html = """
        <tr>
            <td colspan="6" class="empty-row">No open ports were detected during this scan.</td>
        </tr>
        """
        recs_html = (
            '<p class="empty-note">No open ports were detected. Maintain current firewall '
            "restrictions and continue periodic security reviews.</p>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{app_name} - Report ({target})</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
            background-color: #f4f6f9;
            color: #1f2937;
            margin: 0;
            padding: 24px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1050px;
            margin: 0 auto;
            background: #ffffff;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.08);
            padding: 28px 32px;
        }}
        header {{
            border-bottom: 2px solid #e5e7eb;
            padding-bottom: 16px;
            margin-bottom: 22px;
        }}
        h1 {{
            margin: 0 0 6px 0;
            font-size: 26px;
            color: #111827;
        }}
        .subtitle {{
            margin: 0;
            color: #4b5563;
            font-size: 14px;
        }}
        .meta-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 12px;
            margin-bottom: 24px;
            background: #f9fafb;
            padding: 14px 16px;
            border-radius: 8px;
            border: 1px solid #e5e7eb;
        }}
        .meta-item span {{
            display: block;
            font-size: 12px;
            color: #6b7280;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }}
        .meta-item strong {{
            font-size: 15px;
            color: #111827;
        }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
            gap: 12px;
            margin-bottom: 28px;
        }}
        .card {{
            border-radius: 8px;
            padding: 14px;
            color: #ffffff;
            text-align: center;
        }}
        .card .count {{
            font-size: 26px;
            font-weight: 700;
            display: block;
        }}
        .card .label {{
            font-size: 13px;
            opacity: 0.95;
        }}
        h2 {{
            font-size: 19px;
            margin: 24px 0 12px 0;
            color: #111827;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 24px;
            font-size: 14px;
        }}
        th, td {{
            border: 1px solid #e5e7eb;
            padding: 10px 12px;
            text-align: left;
            vertical-align: top;
        }}
        th {{
            background-color: #f3f4f6;
            font-weight: 600;
        }}
        tr:nth-child(even) {{
            background-color: #fafafa;
        }}
        .badge {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 999px;
            color: #ffffff;
            font-size: 12px;
            font-weight: 600;
            white-space: nowrap;
        }}
        .rec-card {{
            border: 1px solid #e5e7eb;
            border-left: 5px solid #616161;
            border-radius: 6px;
            padding: 14px 16px;
            margin-bottom: 12px;
            background: #ffffff;
        }}
        .rec-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 8px;
        }}
        .rec-card p {{
            margin: 4px 0;
            font-size: 14px;
        }}
        .empty-row, .empty-note {{
            text-align: center;
            color: #4b5563;
            padding: 16px;
        }}
        footer {{
            margin-top: 28px;
            padding-top: 14px;
            border-top: 1px solid #e5e7eb;
            font-size: 12px;
            color: #6b7280;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>{app_name}</h1>
            <p class="subtitle">Network Security Assessment Report (Defensive Rule-Based Analysis)</p>
        </header>

        <section class="meta-grid">
            <div class="meta-item">
                <span>Target IP</span>
                <strong>{target}</strong>
            </div>
            <div class="meta-item">
                <span>Scan Date &amp; Time</span>
                <strong>{scan_time}</strong>
            </div>
            <div class="meta-item">
                <span>Scan Status</span>
                <strong>{status}</strong>
            </div>
            <div class="meta-item">
                <span>Total Open Ports</span>
                <strong>{total_open}</strong>
            </div>
        </section>

        <h2>Risk Summary</h2>
        <section class="summary-grid">
            <div class="card" style="background-color: #1f2937;">
                <span class="count">{total_open}</span>
                <span class="label">Total Open Ports</span>
            </div>
            <div class="card" style="background-color: {RISK_COLORS['Critical']};">
                <span class="count">{count_of('Critical')}</span>
                <span class="label">Critical</span>
            </div>
            <div class="card" style="background-color: {RISK_COLORS['High']};">
                <span class="count">{count_of('High')}</span>
                <span class="label">High Risk</span>
            </div>
            <div class="card" style="background-color: {RISK_COLORS['Medium']};">
                <span class="count">{count_of('Medium')}</span>
                <span class="label">Medium Risk</span>
            </div>
            <div class="card" style="background-color: {RISK_COLORS['Low']};">
                <span class="count">{count_of('Low')}</span>
                <span class="label">Low Risk</span>
            </div>
            <div class="card" style="background-color: {RISK_COLORS['Informational']};">
                <span class="count">{count_of('Informational')}</span>
                <span class="label">Informational</span>
            </div>
        </section>

        <h2>Detailed Findings</h2>
        <table>
            <thead>
                <tr>
                    <th>Port</th>
                    <th>Protocol</th>
                    <th>Service</th>
                    <th>Version</th>
                    <th>Risk Level</th>
                    <th>Assessment Reason</th>
                </tr>
            </thead>
            <tbody>
                {rows_html}
            </tbody>
        </table>

        <h2>Security Recommendations</h2>
        <section>
            {recs_html}
        </section>

        <footer>
            Note: This report provides a basic rule-based defensive security assessment based on open ports and detected service banners. It is not a substitute for a comprehensive vulnerability audit or penetration test.
        </footer>
    </div>
</body>
</html>
"""


def export_html_report(assessment: Dict[str, Any], output_path: str) -> Path:
    """Write the assessment report to an HTML file."""
    target_path = Path(output_path)
    html_content = render_html_report(assessment)

    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(html_content, encoding="utf-8")
    except OSError as exc:
        raise ReportError(f"Could not save HTML report to '{target_path}': {exc}") from exc

    return target_path

