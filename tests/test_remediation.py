"""Tests for rule-based dependency fixes and diff handling."""

import subprocess
from pathlib import Path

import pytest

from guardian.core.errors import RemediationError
from guardian.core.models import Finding, Severity
from guardian.remediation.dependency_fixer import plan_dependency_fix
from guardian.remediation.diff import make_unified_diff, match_line_endings, parse_diff_paths
from guardian.validation.sandbox import SandboxRunner


def _finding(pkg, ver, eco, cve, fixed, path="requirements.txt"):
    return Finding(
        id=f"{cve}-{pkg}", title=f"{cve} in {pkg}", description="d", severity=Severity.HIGH,
        scanner="osv-scanner", package_name=pkg, package_version=ver, ecosystem=eco,
        cve_id=cve, fixed_version=fixed, file_path=path,
    )


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "requirements.txt").write_bytes(b"requests==2.19.0  # http\npyyaml==5.1\nhttpx>=0.27.0,<1.0\n")
    (tmp_path / "package.json").write_bytes(b'{\n  "dependencies": {\n    "lodash": "^4.17.15"\n  }\n}\n')
    (tmp_path / "pyproject.toml").write_bytes(
        b'[project]\r\nname = "demo"\r\ndependencies = ["PyYAML>=5.1"]\r\n'
        b'[tool.poetry.dependencies]\r\npyyaml = "^5.1"\r\n'
    )
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    return tmp_path


def _apply(repo, diff):
    SandboxRunner()._apply_patch(repo, diff)


def test_combines_cves_into_lowest_safe_version_across_manifests(repo):
    fix = plan_dependency_fix(repo, [
        _finding("pyyaml", "5.1", "PyPI", "CVE-2020-1747", "5.3.1"),
        _finding("pyyaml", "5.1", "PyPI", "CVE-2020-14343", "5.4"),
    ])
    assert fix.target_version == "5.4"
    assert fix.resolved_ids == ["CVE-2020-14343", "CVE-2020-1747"]
    assert fix.modified_files == ["pyproject.toml", "requirements.txt"]
    _apply(repo, fix.diff)
    assert b"pyyaml==5.4\n" in (repo / "requirements.txt").read_bytes()
    pyproject = (repo / "pyproject.toml").read_bytes()
    # CRLF file stays CRLF; PEP 621 and Poetry entries both updated; project name untouched
    assert b'dependencies = ["PyYAML>=5.4"]\r\n' in pyproject
    assert b'pyyaml = "^5.4"\r\n' in pyproject
    assert b'name = "demo"\r\n' in pyproject


def test_keeps_comment_and_removes_conflicting_upper_bound(repo):
    fix = plan_dependency_fix(repo, [_finding("httpx", "0.27.0", "PyPI", "CVE-X", "1.2.0")])
    _apply(repo, fix.diff)
    text = (repo / "requirements.txt").read_text()
    assert "httpx>=1.2.0\n" in text and "requests==2.19.0  # http" in text
    assert any("Removed constraint '<1.0'" in r for r in fix.potential_regressions)
    assert any("Major version change" in r for r in fix.potential_regressions)


def test_indirect_dependency_gets_minimum_version_line(repo):
    fix = plan_dependency_fix(repo, [_finding("httpx2", "2.9.1", "PyPI", "CVE-2026-84382", "2.12.0")])
    assert "indirect" in fix.explanation
    _apply(repo, fix.diff)
    assert "httpx2>=2.12.0  # indirect dependency" in (repo / "requirements.txt").read_text()


def test_npm_dependency_keeps_range_prefix(repo):
    fix = plan_dependency_fix(repo, [_finding("lodash", "4.17.15", "npm", "CVE-2020-8203", "4.17.19", "package.json")])
    _apply(repo, fix.diff)
    assert '"lodash": "^4.17.19"' in (repo / "package.json").read_text()


def test_lock_file_is_flagged(repo):
    (repo / "poetry.lock").write_text("# lock\n")
    subprocess.run(["git", "add", "poetry.lock"], cwd=repo, check=True)
    fix = plan_dependency_fix(repo, [_finding("pyyaml", "5.1", "PyPI", "CVE-1", "5.4")])
    assert any("poetry.lock was not updated" in r for r in fix.potential_regressions)


@pytest.mark.parametrize("finding, reason", [
    (_finding("requests", "2.19.0", "PyPI", "CVE-Y", None), "No scanner reported a fixed version"),
    (_finding("requests", "2.19.0", "PyPI", "CVE-Y", "2.0.0"), "No scanner reported a fixed version"),
    (_finding("python", "3.13.15", "binary", "CVE-Z", "3.13.16"), "support PyPI and npm"),
    (_finding("left-pad", "1.0.0", "npm", "CVE-N", "1.3.0", "package.json"), "indirect npm dependency"),
])
def test_no_fix_reasons(repo, finding, reason):
    with pytest.raises(RemediationError, match=reason):
        plan_dependency_fix(repo, [finding])


def test_hash_pinned_requirement_is_refused(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.1 --hash=sha256:abc\n")
    with pytest.raises(RemediationError, match="hashes"):
        plan_dependency_fix(tmp_path, [_finding("pyyaml", "5.1", "PyPI", "CVE-1", "5.4")])


def test_diff_parser_is_not_fooled_by_removed_lines_starting_with_dashes():
    diff = make_unified_diff("notes.txt", "-- comment\nkeep\n", "keep\n")
    assert "--- comment" in diff  # the removed line looks like a header
    assert parse_diff_paths(diff) == ["notes.txt"]
    assert parse_diff_paths(diff + "--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-A\n+B\n") == ["notes.txt", ".env"]


def test_diff_marks_missing_final_newline_and_applies(tmp_path):
    (tmp_path / "f.txt").write_bytes(b"a\nb")
    diff = make_unified_diff("f.txt", "a\nb", "a\nc")
    assert "\\ No newline at end of file" in diff
    _apply(tmp_path, diff)
    assert (tmp_path / "f.txt").read_bytes() == b"a\nc"


def test_match_line_endings_converts_lf_diff_for_crlf_file(tmp_path):
    (tmp_path / "w.yml").write_bytes(b"a: 1\r\nb: 2\r\n")
    lf_diff = "--- a/w.yml\n+++ b/w.yml\n@@ -1,2 +1,2 @@\n a: 1\n-b: 2\n+b: 3\n"
    fixed = match_line_endings(lf_diff, tmp_path)
    assert " a: 1\r\n-b: 2\r\n+b: 3\r\n" in fixed and fixed.startswith("--- a/w.yml\n")
    _apply(tmp_path, fixed)
    assert (tmp_path / "w.yml").read_bytes() == b"a: 1\r\nb: 3\r\n"
