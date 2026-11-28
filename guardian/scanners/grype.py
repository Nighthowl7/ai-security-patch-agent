"""Grype integration for vulnerability scanning."""

import json
import subprocess
from pathlib import Path
from typing import List, Tuple
from guardian.core.models import Finding, FindingStatus, SBOMReport, Severity
from guardian.scanners.base import BaseScanner, find_tool, parse_anchore_version, relative_path


class GrypeScanner(BaseScanner):
    """Scans repository for vulnerabilities using Anchore Grype."""

    @property
    def name(self) -> str:
        return "grype"

    _SEVERITY_MAP = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "NEGLIGIBLE": Severity.INFO,
    }

    def is_available(self) -> bool:
        return find_tool("grype") is not None

    def get_version(self) -> str:
        tool = find_tool("grype")
        if tool:
            try:
                res = subprocess.check_output([tool, "version"], text=True, timeout=10)
                return parse_anchore_version(res, "grype-cli")
            except Exception:
                return "grype-cli"
        return "grype-fallback-v1"

    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        findings: List[Finding] = []
        tool = find_tool("grype")
        if not tool:
            return findings, []

        try:
            res = subprocess.run(
                [tool, f"dir:{repo_path}", "-o", "json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
            )
            if res.returncode != 0:
                lines = res.stderr.strip().splitlines()
                raise RuntimeError(lines[-1] if lines else f"exit code {res.returncode}")
            data = json.loads(res.stdout)
            for match in data.get("matches", []):
                vuln = match.get("vulnerability", {})
                artifact = match.get("artifact", {})
                pkg_name = artifact.get("name", "unknown").lower()
                pkg_ver = artifact.get("version", "unknown")
                vuln_id = vuln.get("id", "UNKNOWN-GRYPE")
                sev = self._SEVERITY_MAP.get(vuln.get("severity", "").upper(), Severity.MEDIUM)
                fixed_vers = vuln.get("fix", {}).get("versions", [])
                # Grype keys Python matches by GHSA; the CVE lives in relatedVulnerabilities.
                related = [r.get("id", "") for r in match.get("relatedVulnerabilities", [])]
                cve_id = next((i for i in [vuln_id, *related] if i.startswith("CVE-")), None)
                locations = artifact.get("locations") or [{}]
                file_path = relative_path(repo_path, locations[0].get("path"))

                findings.append(
                    Finding(
                        id=f"GRYPE-{vuln_id}-{pkg_name}",
                        title=f"{cve_id or vuln_id} in {pkg_name} {pkg_ver}",
                        description=vuln.get("description") or f"Vulnerability {vuln_id} detected by Grype",
                        severity=sev,
                        cve_id=cve_id,
                        cvss_score=self._extract_cvss(vuln),
                        package_name=pkg_name,
                        package_version=pkg_ver,
                        ecosystem=artifact.get("type", "unknown"),
                        file_path=file_path,
                        scanner="grype",
                        finding_status=FindingStatus.EXISTING,
                        fixed_version=fixed_vers[0] if fixed_vers else None,
                        evidence={"grype_id": vuln_id, "grype_datasource": vuln.get("dataSource")},
                    )
                )
        except Exception as e:
            self.last_error = f"grype failed: {e}"

        return findings, []

    def _extract_cvss(self, vuln: dict) -> float:
        cvss_list = vuln.get("cvss", [])
        if cvss_list and isinstance(cvss_list, list):
            try:
                metrics = cvss_list[0].get("metrics", {})
                score = metrics.get("baseScore")
                if score is not None:
                    return float(score)
            except Exception:
                pass
        return 5.0
