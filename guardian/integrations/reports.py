"""JSON and HTML security report generation."""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from guardian.core.models import ScanReport
from guardian.agents.state import PatchProposal
from guardian.validation.gate import VerificationGateResult


class ReportGenerator:
    """Generates standalone JSON and interactive HTML reports."""

    @staticmethod
    def generate_json_report(
        scan_report: ScanReport,
        patches: Optional[Dict[str, PatchProposal]] = None,
        verification_results: Optional[Dict[str, VerificationGateResult]] = None,
    ) -> str:
        data = {
            "report_version": "1.0",
            "generated_at": datetime.utcnow().isoformat(),
            "scan_report": scan_report.model_dump(),
            "patches": {k: p.model_dump() for k, p in (patches or {}).items()},
            "verification_results": {
                k: v.model_dump() for k, v in (verification_results or {}).items()
            },
        }
        return json.dumps(data, indent=2, default=str)

    @staticmethod
    def _kev_cell(f) -> str:
        if f.kev_status:
            return "🚨 Yes"
        if not f.cve_id:
            return "-"
        ti = f.evidence.get("threat_intel") or {}
        return "No" if ti.get("kev") is False else "Unknown"

    @staticmethod
    def _threat_intel_line(scan_report) -> str:
        ti = scan_report.threat_intel or {}
        if not ti:
            return "not looked up"
        kev, epss = ti.get("kev", {}), ti.get("epss", {})
        kev_text = f"CISA KEV {kev.get('status', 'unknown')}"
        if kev.get("fetched_at"):
            kev_text += f" (downloaded {kev['fetched_at'][:16].replace('T', ' ')} UTC, {kev.get('entries', 0)} entries)"
        epss_text = f"FIRST EPSS {epss.get('status', 'unknown')} ({epss.get('scored', 0)} of {epss.get('requested', 0)} CVEs scored)"
        details = "; ".join(d for d in (kev.get("detail"), epss.get("detail")) if d)
        return f"{kev_text}; {epss_text}" + (f". Note: {details}" if details else "")

    @staticmethod
    def generate_html_report(
        scan_report: ScanReport,
        patches: Optional[Dict[str, PatchProposal]] = None,
        verification_results: Optional[Dict[str, VerificationGateResult]] = None,
    ) -> str:
        findings_rows = ""
        for f in scan_report.findings:
            sev_color = {
                "CRITICAL": "#ef4444",
                "HIGH": "#f97316",
                "MEDIUM": "#eab308",
                "LOW": "#3b82f6",
                "INFO": "#6b7280",
            }.get(f.severity.value, "#6b7280")

            findings_rows += f"""
            <tr>
              <td><code>{f.cve_id or f.id}</code></td>
              <td><span style="background:{sev_color};color:white;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:12px;">{f.severity.value}</span></td>
              <td><b>{f.package_name or '-'}</b></td>
              <td><b>{f.contextual_risk_score}</b> / 100</td>
              <td>{ReportGenerator._kev_cell(f)}</td>
              <td>{f.dependency_exposure}</td>
              <td><code>{f.finding_status.value}</code></td>
              <td>{f.description[:120]}...</td>
            </tr>
            """

        patches_html = ""
        if patches:
            for cid, p in patches.items():
                patches_html += f"""
                <div style="background:#1e293b;color:#f8fafc;padding:16px;border-radius:8px;margin-bottom:16px;">
                  <h3>Patch for {cid} <span style="font-size:12px;color:#94a3b8;">(SHA-256: {p.patch_hash[:16]}...)</span></h3>
                  <p>{p.explanation}</p>
                  <pre style="background:#0f172a;padding:12px;border-radius:6px;overflow-x:auto;"><code>{p.diff_content}</code></pre>
                </div>
                """
        else:
            patches_html = "<p>No patches proposed for this scan.</p>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Guardian Security Report - {scan_report.repo_info.name}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    .header {{ background: #1e293b; padding: 24px; border-radius: 12px; margin-bottom: 24px; }}
    .badge {{ display: inline-block; padding: 6px 14px; border-radius: 6px; font-weight: bold; font-size: 14px; }}
    .badge-BLOCK {{ background: #ef4444; color: white; }}
    .badge-REVIEW {{ background: #f97316; color: white; }}
    .badge-ALLOW {{ background: #10b981; color: white; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 16px; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #334155; font-size: 14px; }}
    th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ Guardian Security Report</h1>
      <p><b>Repository:</b> {scan_report.repo_info.name} | <b>Head SHA:</b> <code>{scan_report.repo_info.head_commit_sha}</code></p>
      <p><b>Verdict:</b> <span class="badge badge-{scan_report.verdict.value}">{scan_report.verdict.value}</span> - {scan_report.verdict_summary}</p>
      <p><b>Exploit data:</b> {ReportGenerator._threat_intel_line(scan_report)}</p>
    </div>

    <h2>Vulnerability Findings ({len(scan_report.findings)})</h2>
    <table>
      <thead>
        <tr><th>ID</th><th>Severity</th><th>Package</th><th>Contextual Risk</th><th>KEV</th><th>Exposure</th><th>Status</th><th>Description</th></tr>
      </thead>
      <tbody>
        {findings_rows}
      </tbody>
    </table>

    <h2 style="margin-top:32px;">Proposed Patches</h2>
    {patches_html}
  </div>
</body>
</html>
"""
