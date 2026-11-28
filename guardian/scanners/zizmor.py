"""zizmor integration for GitHub Actions workflow security checks."""

import json
import re
import subprocess
from pathlib import Path
from typing import List, Tuple
from guardian.core.models import Finding, FindingStatus, SBOMReport, Severity
from guardian.scanners.base import BaseScanner, find_tool, relative_path


class ZizmorScanner(BaseScanner):
    """Scans GitHub Actions workflows for security misconfigurations using zizmor or fallback."""

    @property
    def name(self) -> str:
        return "zizmor"

    _SEVERITY_MAP = {
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "INFORMATIONAL": Severity.INFO,
        "UNKNOWN": Severity.INFO,
    }

    def is_available(self) -> bool:
        return find_tool("zizmor") is not None

    def get_version(self) -> str:
        tool = find_tool("zizmor")
        if tool:
            try:
                res = subprocess.check_output([tool, "--version"], text=True, timeout=10)
                return res.strip()
            except Exception:
                return "zizmor-cli"
        return "zizmor-fallback-v1"

    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        tool = find_tool("zizmor")
        if tool:
            if not (repo_path / ".github").exists():
                return [], []  # nothing to audit; zizmor errors on repos without workflows
            try:
                return self._native_scan(tool, repo_path), []
            except Exception as e:
                self.last_error = f"zizmor failed, used fallback: {e}"

        # Fallback Workflow Inspector for GitHub Actions
        findings = self._fallback_workflow_scan(repo_path)
        return findings, []

    def _native_scan(self, tool: str, repo_path: Path) -> List[Finding]:
        # --offline: no GitHub API calls, keeps scans deterministic and credential-free.
        res = subprocess.run(
            [tool, "--format", "json", "--offline", str(repo_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        # Exit codes: 0 = clean, 10-14 = findings by max severity, anything else = error.
        if res.returncode != 0 and not 10 <= res.returncode <= 14:
            lines = res.stderr.strip().splitlines()
            raise RuntimeError(lines[-1] if lines else f"exit code {res.returncode}")

        data = json.loads(res.stdout) if res.stdout.strip() else []
        findings: List[Finding] = []
        for item in data:
            rule_id = item.get("ident", "gha-misconfig")
            desc = item.get("desc", "GitHub Actions misconfiguration detected")
            determinations = item.get("determinations", {})
            sev = self._SEVERITY_MAP.get(str(determinations.get("severity", "")).upper(), Severity.MEDIUM)

            locations = item.get("locations", [])
            loc = next(
                (l for l in locations if l.get("symbolic", {}).get("kind") == "Primary"),
                locations[0] if locations else {},
            )
            symbolic = loc.get("symbolic", {})
            key = next(iter(symbolic.get("key", {}).values()), {}) or {}
            file_path = relative_path(repo_path, key.get("verbatim_path") or key.get("given_path"))
            start = loc.get("concrete", {}).get("location", {}).get("start_point", {})
            line = start.get("row") + 1 if isinstance(start.get("row"), int) else None
            annotation = symbolic.get("annotation")
            feature = loc.get("concrete", {}).get("feature", "")

            findings.append(
                Finding(
                    id=f"ZIZMOR-{rule_id}-{file_path or 'workflow'}-{line or 0}",
                    title=f"GitHub Actions: {desc}",
                    description=f"{desc}: {annotation}" if annotation else desc,
                    severity=sev,
                    file_path=file_path,
                    line_number=line,
                    scanner="zizmor",
                    finding_status=FindingStatus.EXISTING,
                    evidence={
                        "rule": rule_id,
                        "url": item.get("url"),
                        "confidence": determinations.get("confidence"),
                        "matched": feature.strip(),
                    },
                )
            )
        return findings

    def _fallback_workflow_scan(self, repo_path: Path) -> List[Finding]:
        findings: List[Finding] = []
        workflow_dir = repo_path / ".github" / "workflows"
        if not workflow_dir.exists():
            return findings

        for wf in workflow_dir.glob("*.y*ml"):
            try:
                content = wf.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
                rel_path = str(wf.relative_to(repo_path))

                for idx, line in enumerate(lines, start=1):
                    # Check 1: Script injection in run steps (e.g. ${{ github.event.issue.title }})
                    if re.search(r"run:.*\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|comment\.body)", line):
                        findings.append(
                            Finding(
                                id=f"ZIZMOR-script-injection-{wf.stem}-{idx}",
                                title="Potential Script Injection via untrusted github context",
                                description="Found direct expression interpolation in a shell run step, which may lead to command execution.",
                                severity=Severity.HIGH,
                                file_path=rel_path,
                                line_number=idx,
                                scanner="zizmor",
                                finding_status=FindingStatus.EXISTING,
                                evidence={"matched_line": line.strip(), "check": "script_injection"},
                            )
                        )

                    # Check 2: Unpinned 3rd-party GitHub Actions (e.g. uses: actions/checkout@main instead of SHA)
                    if re.search(r"uses:\s+([a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)@(main|master)\b", line):
                        action_match = re.search(r"uses:\s+([^\s]+)", line)
                        action_name = action_match.group(1) if action_match else "action"
                        findings.append(
                            Finding(
                                id=f"ZIZMOR-unpinned-action-{wf.stem}-{idx}",
                                title=f"Unpinned mutable action reference: {action_name}",
                                description="GitHub Actions should be pinned to a full-length commit SHA to prevent supply-chain attacks.",
                                severity=Severity.MEDIUM,
                                file_path=rel_path,
                                line_number=idx,
                                scanner="zizmor",
                                finding_status=FindingStatus.EXISTING,
                                evidence={"action": action_name, "check": "unpinned_action"},
                            )
                        )

                    # Check 3: pull_request_target trigger with checkout
                    if "pull_request_target" in line:
                        findings.append(
                            Finding(
                                id=f"ZIZMOR-pr-target-{wf.stem}-{idx}",
                                title="Usage of pull_request_target trigger",
                                description="pull_request_target runs in the context of the base repo and has access to repository secrets.",
                                severity=Severity.MEDIUM,
                                file_path=rel_path,
                                line_number=idx,
                                scanner="zizmor",
                                finding_status=FindingStatus.EXISTING,
                                evidence={"trigger": "pull_request_target"},
                            )
                        )
            except Exception:
                continue

        return findings
