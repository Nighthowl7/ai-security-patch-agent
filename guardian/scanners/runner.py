"""Modular scanner runner with unified findings normalization and diff awareness."""

import re
import shutil
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from guardian.core.repo_files import list_git_files
from guardian.core.models import (
    Finding,
    FindingStatus,
    RepositoryInfo,
    ScanReport,
    ScannerStatus,
    SBOMReport,
)
from guardian.scanners.base import BaseScanner
from guardian.scanners.syft import SyftScanner
from guardian.scanners.osv import OSVScanner
from guardian.scanners.grype import GrypeScanner
from guardian.scanners.zizmor import ZizmorScanner
from guardian.risk.engine import RiskEngine
from guardian.risk.threat_intel import ThreatIntelService
from guardian.risk.policy import PolicyEngine


class ScannerRunner:
    """Orchestrates scanners, normalizes findings, and handles base vs head diffs."""

    def __init__(self, scanners: Optional[List[BaseScanner]] = None):
        self.scanners: List[BaseScanner] = scanners or [
            SyftScanner(),
            OSVScanner(),
            GrypeScanner(),
            ZizmorScanner(),
        ]
        self.risk_engine = RiskEngine(ThreatIntelService())
        self.policy_engine = PolicyEngine()

    def run_scan(
        self,
        repo_info: RepositoryInfo,
        base_findings: Optional[List[Finding]] = None,
    ) -> ScanReport:
        scan_id = f"scan-{repo_info.repo_id}-{int(time.time())}"
        started_at = datetime.utcnow()
        repo_path, scan_view = self._create_scan_view(Path(repo_info.local_path))
        try:
            return self._run_scan_on(repo_path, repo_info, scan_id, started_at, base_findings)
        finally:
            if scan_view is not None:
                self._remove_scan_view(scan_view)

    @staticmethod
    def _remove_scan_view(path: Path, attempts: int = 5) -> None:
        # On Windows a just-written directory can be briefly held open (e.g. by
        # antivirus), making the final rmdir fail; retry instead of leaking it.
        for attempt in range(attempts):
            shutil.rmtree(path, ignore_errors=True)
            if not path.exists():
                return
            time.sleep(0.1 * (attempt + 1))

    def _create_scan_view(self, repo_path: Path) -> Tuple[Path, Optional[Path]]:
        """Copies the non-ignored files into a temporary directory so every scanner
        (CLI or fallback) skips .venv, node_modules, build output and anything else
        .gitignore excludes. Returns (path_to_scan, temp_dir_to_delete)."""
        files = list_git_files(repo_path)
        if files is None:
            return repo_path, None  # not a git repo: scan as-is

        view = Path(tempfile.mkdtemp(prefix="guardian_scan_"))
        root = repo_path.resolve()
        for rel in files:
            src = repo_path / rel
            # Skip symlinks (may point outside the repo), deleted-but-tracked files
            # and submodule entries (directories).
            if src.is_symlink() or not src.is_file():
                continue
            if not src.resolve().is_relative_to(root):
                continue
            dest = view / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
        return view, view

    def _run_scan_on(
        self,
        repo_path: Path,
        repo_info: RepositoryInfo,
        scan_id: str,
        started_at: datetime,
        base_findings: Optional[List[Finding]],
    ) -> ScanReport:
        scanner_statuses: List[ScannerStatus] = []
        all_findings: List[Finding] = []
        all_sboms: List[SBOMReport] = []

        for scanner in self.scanners:
            start_t = time.time()
            avail = scanner.is_available()
            version = scanner.get_version()
            err_msg = None
            scanner.last_error = None

            try:
                findings, sboms = scanner.scan(repo_path)
                all_findings.extend(findings)
                all_sboms.extend(sboms)
                err_msg = scanner.last_error
            except Exception as e:
                err_msg = str(e)

            duration = round(time.time() - start_t, 3)
            scanner_statuses.append(
                ScannerStatus(
                    scanner_name=scanner.name,
                    available=avail,
                    version=version,
                    error_message=err_msg,
                    duration_seconds=duration,
                )
            )

        # Merge and deduplicate findings
        unified_findings = self._deduplicate_findings(all_findings)

        # Merge SBOMs into single primary SBOM
        merged_sbom = self._merge_sboms(all_sboms)

        # Static usage & dependency exposure detection
        self._enrich_findings_with_codebase(unified_findings, merged_sbom, repo_path)

        # Identify introduced, existing, and fixed vulnerabilities
        if base_findings is not None:
            unified_findings = self._classify_diff_findings(unified_findings, base_findings)

        # Calculate Contextual Risk Scores and Policy Verdicts
        ranked_findings = self.risk_engine.evaluate_findings(unified_findings)
        verdict, verdict_summary = self.policy_engine.evaluate_report(ranked_findings)

        return ScanReport(
            scan_id=scan_id,
            repo_info=repo_info,
            started_at=started_at,
            completed_at=datetime.utcnow(),
            scanner_statuses=scanner_statuses,
            sbom=merged_sbom,
            findings=ranked_findings,
            verdict=verdict,
            verdict_summary=verdict_summary,
            threat_intel=self.risk_engine.last_summary,
        )

    def _deduplicate_findings(self, findings: List[Finding]) -> List[Finding]:
        seen: Dict[str, Finding] = {}
        for f in findings:
            if f.package_name and f.cve_id:
                # A CVE in a given package version is one issue no matter how many
                # files carry it (e.g. python.exe and pythonw.exe in the same env).
                key = f"{f.package_name}:{f.package_version or ''}:{f.cve_id}"
            else:
                # Code/config findings are per location: two lines are two fixes.
                key = f"{f.package_name or ''}:{f.cve_id or f.id}:{f.file_path or ''}:{f.line_number or 0}"
            if key not in seen:
                seen[key] = f
            else:
                # Merge evidence, keeping every location the issue was found at
                kept = seen[key]
                locations = kept.evidence.get("locations") or ([kept.file_path] if kept.file_path else [])
                if f.file_path and f.file_path not in locations:
                    locations.append(f.file_path)
                kept.evidence.update(f.evidence)
                if locations:
                    kept.evidence["locations"] = locations
                if not seen[key].cve_id and f.cve_id:
                    seen[key].cve_id = f.cve_id
                if not seen[key].fixed_version and f.fixed_version:
                    seen[key].fixed_version = f.fixed_version
        return list(seen.values())

    def _merge_sboms(self, sboms: List[SBOMReport]) -> Optional[SBOMReport]:
        if not sboms:
            return None
        combined_comps = {}
        for s in sboms:
            for c in s.components:
                key = f"{c.name}@{c.version}"
                if key not in combined_comps:
                    combined_comps[key] = c
                else:
                    combined_comps[key].file_paths.extend(c.file_paths)
                    combined_comps[key].file_paths = list(set(combined_comps[key].file_paths))

        return SBOMReport(
            format="CycloneDX-JSON",
            tool="guardian-unified-sbom",
            components=list(combined_comps.values()),
        )

    def _enrich_findings_with_codebase(
        self, findings: List[Finding], sbom: Optional[SBOMReport], repo_path: Path
    ):
        """Enriches findings with static import analysis and dependency exposure."""
        source_files = list(repo_path.glob("**/*.py")) + list(repo_path.glob("**/*.js")) + list(repo_path.glob("**/*.ts"))
        source_texts = []
        for sf in source_files[:100]:  # Cap check to 100 source files for speed and safety
            try:
                source_texts.append(sf.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                pass
        combined_source = "\n".join(source_texts)

        PACKAGE_MODULE_MAP = {
            "pyyaml": ["yaml", "pyyaml"],
            "beautifulsoup4": ["bs4", "beautifulsoup4"],
            "pillow": ["PIL", "pillow"],
            "scikit-learn": ["sklearn"],
            "opencv-python": ["cv2"],
            "protobuf": ["google.protobuf"],
        }

        for f in findings:
            if f.package_name:
                # 1. Dependency Exposure
                if f.file_path and ("test" in f.file_path.lower() or "dev" in f.file_path.lower()):
                    f.dependency_exposure = "dev"
                elif f.file_path and ("requirements" in f.file_path or "package.json" in f.file_path):
                    f.dependency_exposure = "direct"
                else:
                    f.dependency_exposure = "transitive"

                # 2. Static Usage Evidence (checked against source text imports)
                modules_to_check = PACKAGE_MODULE_MAP.get(f.package_name.lower(), [f.package_name.lower()])
                for mod in modules_to_check:
                    import_pat = rf"(import\s+{re.escape(mod)}\b|from\s+{re.escape(mod)}\b|require\(['\"]{re.escape(mod)}['\"]\))"
                    if re.search(import_pat, combined_source):
                        f.static_usage_evidence = True
                        break

    def _classify_diff_findings(
        self, current_findings: List[Finding], base_findings: List[Finding]
    ) -> List[Finding]:
        """Classifies findings into INTRODUCED, EXISTING, and FIXED."""
        base_signatures: Set[str] = {
            f"{bf.package_name}:{bf.cve_id or bf.id}:{bf.file_path}" for bf in base_findings
        }
        current_signatures: Set[str] = {
            f"{cf.package_name}:{cf.cve_id or cf.id}:{cf.file_path}" for cf in current_findings
        }

        # Current findings: check if INTRODUCED or EXISTING
        for cf in current_findings:
            sig = f"{cf.package_name}:{cf.cve_id or cf.id}:{cf.file_path}"
            if sig not in base_signatures:
                cf.finding_status = FindingStatus.INTRODUCED
            else:
                cf.finding_status = FindingStatus.EXISTING

        # Any base finding not in current is marked FIXED
        for bf in base_findings:
            sig = f"{bf.package_name}:{bf.cve_id or bf.id}:{bf.file_path}"
            if sig not in current_signatures:
                fixed_copy = bf.copy(deep=True)
                fixed_copy.finding_status = FindingStatus.FIXED
                current_findings.append(fixed_copy)

        return current_findings
