"""OSV-Scanner integration for open-source vulnerability scanning."""

import json
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from guardian.core.models import Finding, FindingStatus, SBOMReport, Severity
from guardian.scanners.base import BaseScanner, find_tool, relative_path


class OSVScanner(BaseScanner):
    """Scans repository dependencies against Open Source Vulnerabilities (OSV) database."""

    @property
    def name(self) -> str:
        return "osv-scanner"

    # osv-scanner exit codes: 0 = clean, 1 = vulnerabilities found, 128 = no packages found
    _OK_EXIT_CODES = {0, 1, 128}

    def is_available(self) -> bool:
        return find_tool("osv-scanner") is not None

    def get_version(self) -> str:
        tool = find_tool("osv-scanner")
        if tool:
            try:
                res = subprocess.check_output([tool, "--version"], text=True, timeout=5)
                return res.strip().splitlines()[0]
            except Exception:
                return "osv-scanner-cli"
        return "osv-scanner-fallback-v1"

    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        tool = find_tool("osv-scanner")
        if tool:
            try:
                return self._native_scan(tool, repo_path), []
            except Exception as e:
                self.last_error = f"osv-scanner failed, used fallback: {e}"

        # Fallback vulnerability scanning based on local manifests and known vulnerable patterns
        findings = self._fallback_osv_scan(repo_path)
        return findings, []

    def _run_cli(self, tool: str, repo_path: Path) -> Dict[str, Any]:
        # v2 syntax first, then the v1 form for older installs.
        attempts = [
            [tool, "scan", "source", "--format", "json", "-r", str(repo_path)],
            [tool, "--format", "json", "-r", str(repo_path)],
        ]
        last_err = ""
        for cmd in attempts:
            res = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300
            )
            if res.returncode in self._OK_EXIT_CODES:
                return json.loads(res.stdout) if res.stdout.strip() else {}
            lines = (res.stderr or res.stdout).strip().splitlines()
            last_err = lines[-1] if lines else f"exit code {res.returncode}"
        raise RuntimeError(last_err)

    def _native_scan(self, tool: str, repo_path: Path) -> List[Finding]:
        data = self._run_cli(tool, repo_path)
        findings: List[Finding] = []
        for result in data.get("results", []):
            source = result.get("source") or result.get("packageSource") or {}
            source_path = relative_path(repo_path, source.get("path"))
            for pkg in result.get("packages", []):
                pkg_desc = pkg.get("package", {})
                pkg_name = pkg_desc.get("name", "")
                pkg_ver = pkg_desc.get("version", "")
                ecosystem = pkg_desc.get("ecosystem", "")
                vulns_by_id = {v.get("id"): v for v in pkg.get("vulnerabilities", [])}

                # OSV reports the same issue under several IDs (PYSEC, GHSA, CVE);
                # "groups" collapses those aliases into one logical vulnerability.
                groups = pkg.get("groups") or [
                    {"ids": [vid], "aliases": v.get("aliases", []), "max_severity": ""}
                    for vid, v in vulns_by_id.items()
                ]
                for group in groups:
                    ids = group.get("ids", [])
                    aliases = group.get("aliases", []) + ids
                    group_vulns = [vulns_by_id[i] for i in ids if i in vulns_by_id]
                    primary = group_vulns[0] if group_vulns else {}
                    cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
                    display_id = cve_id or (ids[0] if ids else "UNKNOWN-OSV")
                    summary = primary.get("summary") or primary.get("details") or display_id
                    cvss = self._parse_score(group.get("max_severity"))

                    findings.append(
                        Finding(
                            id=f"OSV-{display_id}-{pkg_name}",
                            title=f"{display_id}: {summary.splitlines()[0][:150]}",
                            description=summary[:500],
                            severity=self._severity_from_score(cvss) if cvss is not None else self._map_severity(primary),
                            cvss_score=cvss,
                            cve_id=cve_id,
                            package_name=pkg_name.lower(),
                            package_version=pkg_ver,
                            ecosystem=ecosystem,
                            file_path=source_path,
                            scanner="osv-scanner",
                            finding_status=FindingStatus.EXISTING,
                            fixed_version=self._fixed_version(group_vulns, pkg_name),
                            evidence={"osv_ids": ids, "aliases": sorted(set(aliases))},
                        )
                    )
        return findings

    @staticmethod
    def _parse_score(raw: Any) -> Optional[float]:
        try:
            return float(raw) if raw not in (None, "") else None
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _severity_from_score(score: float) -> Severity:
        if score >= 9.0:
            return Severity.CRITICAL
        if score >= 7.0:
            return Severity.HIGH
        if score >= 4.0:
            return Severity.MEDIUM
        return Severity.LOW

    @staticmethod
    def _fixed_version(vulns: List[Dict[str, Any]], pkg_name: str) -> Optional[str]:
        for vuln in vulns:
            for affected in vuln.get("affected", []):
                if affected.get("package", {}).get("name", "").lower() != pkg_name.lower():
                    continue
                for rng in affected.get("ranges", []):
                    if rng.get("type") == "GIT":
                        continue  # commit hashes, not installable versions
                    for event in rng.get("events", []):
                        if "fixed" in event:
                            return event["fixed"]
        return None

    def _fallback_osv_scan(self, repo_path: Path) -> List[Finding]:
        """Known vulnerability heuristics for lockfiles and manifests when OSV binary is not present."""
        findings: List[Finding] = []

        # Known critical CVE patterns for offline detection
        known_signatures = [
            ("requests", "2.19.0", "CVE-2018-18074", Severity.HIGH, "Redirect credential leakage in requests"),
            ("flask", "0.12.2", "CVE-2018-1000656", Severity.HIGH, "Improper input handling in Flask json"),
            ("urllib3", "1.24.1", "CVE-2019-11236", Severity.MEDIUM, "CRLF injection in urllib3"),
            ("pyyaml", "5.1", "CVE-2020-14343", Severity.CRITICAL, "Arbitrary code execution through PyYAML load"),
            ("jinja2", "2.10.1", "CVE-2019-10906", Severity.HIGH, "Sandbox escape in Jinja2 template rendering"),
            ("lodash", "4.17.15", "CVE-2020-8203", Severity.HIGH, "Prototype pollution in lodash"),
        ]

        # Scan requirements.txt
        for req in repo_path.glob("**/requirements*.txt"):
            try:
                content = req.read_text(encoding="utf-8", errors="ignore")
                for line_no, line in enumerate(content.splitlines(), start=1):
                    for pkg, ver, cve, sev, desc in known_signatures:
                        if re.search(rf"\b{re.escape(pkg)}[=><~^]*{re.escape(ver)}\b", line, re.IGNORECASE):
                            findings.append(
                                Finding(
                                    id=f"OSV-{cve}-{pkg}",
                                    title=f"{cve}: {desc}",
                                    description=f"Package {pkg} version {ver} is affected by {cve}.",
                                    severity=sev,
                                    cve_id=cve,
                                    package_name=pkg,
                                    package_version=ver,
                                    ecosystem="PyPI",
                                    file_path=str(req.relative_to(repo_path)),
                                    line_number=line_no,
                                    scanner="osv-scanner",
                                    finding_status=FindingStatus.EXISTING,
                                    evidence={"match_line": line.strip(), "rule": "known_cve_signature"},
                                )
                            )
            except Exception:
                continue

        return findings

    def _map_severity(self, vuln: Dict[str, Any]) -> Severity:
        sev_list = vuln.get("severity", [])
        if sev_list and isinstance(sev_list, list):
            score = sev_list[0].get("score", "")
            if "CVSS:3" in score:
                try:
                    val = float(score.split("/")[-1]) if "/" in score else 5.0
                    if val >= 9.0:
                        return Severity.CRITICAL
                    if val >= 7.0:
                        return Severity.HIGH
                    if val >= 4.0:
                        return Severity.MEDIUM
                    return Severity.LOW
                except Exception:
                    pass
        return Severity.HIGH
