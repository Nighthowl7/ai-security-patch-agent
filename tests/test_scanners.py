"""Tests for Syft, OSV, Grype, and Zizmor scanners and the scanner runner."""

import shutil
import tempfile
from pathlib import Path
from guardian.core.models import Finding, FindingStatus, Severity
from guardian.ingestion.repository import RepositoryIngestion
from guardian.scanners.runner import ScannerRunner
from guardian.scanners.syft import SyftScanner
from guardian.scanners.osv import OSVScanner
from guardian.scanners.zizmor import ZizmorScanner


def test_syft_sbom_generation(temp_repo):
    scanner = SyftScanner()
    findings, sboms = scanner.scan(temp_repo)

    assert len(sboms) == 1
    sbom = sboms[0]
    component_names = [c.name for c in sbom.components]
    assert "requests" in component_names
    assert "pyyaml" in component_names


def test_osv_vulnerability_detection(temp_repo):
    scanner = OSVScanner()
    findings, _ = scanner.scan(temp_repo)

    cves = [f.cve_id for f in findings if f.cve_id]
    assert "CVE-2018-18074" in cves or "CVE-2020-14343" in cves


def test_zizmor_workflow_checks(temp_repo):
    scanner = ZizmorScanner()
    findings, _ = scanner.scan(temp_repo)

    # Checks for unpinned action
    unpinned = [f for f in findings if "unpinned" in f.id.lower() or "action" in f.title.lower()]
    assert len(unpinned) >= 1


def test_scanner_runner_diff_classification(temp_repo):
    ingestor = RepositoryIngestion()
    repo_info = ingestor.ingest_local(str(temp_repo))

    runner = ScannerRunner()
    report = runner.run_scan(repo_info)

    assert report.scan_id.startswith("scan-")
    assert report.sbom is not None
    assert len(report.findings) >= 2

    # Check static import detection
    pyyaml_finding = next((f for f in report.findings if f.package_name == "pyyaml"), None)
    if pyyaml_finding:
        assert pyyaml_finding.static_usage_evidence is True
        assert pyyaml_finding.dependency_exposure == "direct"


def test_deduplicate_merges_same_cve_across_files_but_keeps_distinct_locations():
    runner = ScannerRunner(scanners=[ZizmorScanner()])

    def vuln(path, version="3.13.15"):
        return Finding(
            id="GRYPE-CVE-1-python", title="CVE-1 in python", description="", severity=Severity.CRITICAL,
            cve_id="CVE-1", package_name="python", package_version=version, file_path=path, scanner="grype",
        )

    def workflow(line):
        return Finding(
            id=f"ZIZMOR-unpinned-{line}", title="unpinned action", description="", severity=Severity.HIGH,
            file_path=".github/workflows/ci.yml", line_number=line, scanner="zizmor",
        )

    result = runner._deduplicate_findings([
        vuln(".venv/Scripts/python.exe"),
        vuln(".venv/Scripts/pythonw.exe"),
        vuln("other/python.exe", version="3.12.0"),  # different version: separate issue
        workflow(18),
        workflow(21),  # different line: separate fix
    ])

    pythons = [f for f in result if f.package_name == "python"]
    assert len(pythons) == 2
    merged = next(f for f in pythons if f.package_version == "3.13.15")
    assert merged.evidence["locations"] == [".venv/Scripts/python.exe", ".venv/Scripts/pythonw.exe"]
    assert len([f for f in result if f.scanner == "zizmor"]) == 2


def test_scan_view_skips_gitignored_files(temp_repo):
    RepositoryIngestion().ingest_local(str(temp_repo))  # makes temp_repo a git repo
    (temp_repo / ".gitignore").write_text(".venv/\n*.log\n", encoding="utf-8")
    venv_pkg = temp_repo / ".venv" / "lib" / "requirements.txt"
    venv_pkg.parent.mkdir(parents=True)
    venv_pkg.write_text("django==1.2\n", encoding="utf-8")
    (temp_repo / "debug.log").write_text("noise", encoding="utf-8")
    (temp_repo / "new_module.py").write_text("import yaml\n", encoding="utf-8")  # untracked, not ignored

    runner = ScannerRunner(scanners=[ZizmorScanner()])
    view, tmp = runner._create_scan_view(temp_repo)
    try:
        assert tmp is not None and view != temp_repo
        assert (view / "requirements.txt").exists()
        assert (view / "new_module.py").exists()
        assert (view / ".github" / "workflows" / "ci.yml").exists()
        assert not (view / ".venv").exists()
        assert not (view / "debug.log").exists()
        assert not (view / ".git").exists()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_scan_view_falls_back_to_in_place_for_non_git_dir(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    runner = ScannerRunner(scanners=[ZizmorScanner()])
    assert runner._create_scan_view(plain) == (plain, None)


def test_run_scan_removes_scan_view_afterwards(temp_repo, monkeypatch, tmp_path):
    info = RepositoryIngestion().ingest_local(str(temp_repo))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    ScannerRunner(scanners=[ZizmorScanner()]).run_scan(info)
    assert not list(tmp_path.glob("guardian_scan_*"))


def test_run_scan_ignores_dependencies_in_gitignored_dirs(temp_repo):
    info = RepositoryIngestion().ingest_local(str(temp_repo))
    (temp_repo / ".gitignore").write_text(".venv/\n", encoding="utf-8")
    hidden = temp_repo / ".venv" / "requirements.txt"
    hidden.parent.mkdir()
    hidden.write_text("django==1.2\n", encoding="utf-8")

    report = ScannerRunner().run_scan(info)
    assert report.findings, "tracked requirements.txt should still produce findings"
    assert not any((f.file_path or "").startswith(".venv") for f in report.findings)
    assert not any(f.package_name == "django" for f in report.findings)
