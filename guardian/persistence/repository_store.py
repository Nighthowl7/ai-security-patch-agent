"""High-level persistence store for all Guardian entities."""

import json
from typing import Any, Dict, List, Optional
from guardian.core.models import (
    Finding,
    FindingStatus,
    PolicyVerdict,
    RepositoryInfo,
    RepositoryType,
    ScanReport,
    Severity,
)
from guardian.agents.state import (
    AgentWorkflowState,
    InvestigationEvidence,
    PatchProposal,
    VerificationReport,
)
from guardian.validation.approval import ApprovalRecord, ApprovalStatus
from guardian.validation.gate import VerificationGateResult
from guardian.persistence.database import DatabaseManager


class PersistentStore:
    """Provides strongly-typed SQLite persistence for all Guardian artifacts."""

    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.db = db_manager or DatabaseManager()

    # --- Repositories ---
    def save_repository(self, repo: RepositoryInfo):
        with self.db.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO repositories
                (repo_id, name, source_type, source_uri, local_path, base_commit_sha, head_commit_sha, branch, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    repo.repo_id,
                    repo.name,
                    repo.source_type.value,
                    repo.source_uri,
                    repo.local_path,
                    repo.base_commit_sha,
                    repo.head_commit_sha,
                    repo.branch,
                    repo.ingested_at.isoformat(),
                ),
            )
            conn.commit()

    def get_repository(self, repo_id: str) -> Optional[RepositoryInfo]:
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM repositories WHERE repo_id = ?;", (repo_id,))
            row = cursor.fetchone()
            if row:
                return RepositoryInfo(
                    repo_id=row["repo_id"],
                    name=row["name"],
                    source_type=RepositoryType(row["source_type"]),
                    source_uri=row["source_uri"],
                    local_path=row["local_path"],
                    base_commit_sha=row["base_commit_sha"],
                    head_commit_sha=row["head_commit_sha"],
                    branch=row["branch"],
                    ingested_at=row["ingested_at"],
                )
        return None

    def list_repositories(self) -> List[RepositoryInfo]:
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM repositories ORDER BY ingested_at DESC;")
            return [
                RepositoryInfo(
                    repo_id=row["repo_id"],
                    name=row["name"],
                    source_type=RepositoryType(row["source_type"]),
                    source_uri=row["source_uri"],
                    local_path=row["local_path"],
                    base_commit_sha=row["base_commit_sha"],
                    head_commit_sha=row["head_commit_sha"],
                    branch=row["branch"],
                    ingested_at=row["ingested_at"],
                )
                for row in cursor.fetchall()
            ]

    def delete_repository(self, repo_id: str) -> bool:
        """Deletes a repository; scans, findings, patches, approvals and validation
        results cascade via foreign keys. Audit events are kept on purpose so the
        hash chain stays intact. Returns True if a row was deleted."""
        prefix = f"scan:{repo_id}:"
        with self.db.get_connection() as conn:
            cursor = conn.execute("DELETE FROM repositories WHERE repo_id = ?;", (repo_id,))
            conn.execute(
                "DELETE FROM cache_records WHERE substr(cache_key, 1, ?) = ?;",
                (len(prefix), prefix),
            )
            conn.commit()
            return cursor.rowcount > 0

    # --- Scans & Findings ---
    def save_scan(self, report: ScanReport):
        with self.db.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (scan_id, repo_id, verdict, verdict_summary, scanner_statuses_json, sbom_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    report.scan_id,
                    report.repo_info.repo_id,
                    report.verdict.value,
                    report.verdict_summary,
                    json.dumps([s.model_dump() for s in report.scanner_statuses]),
                    report.sbom.model_dump_json() if report.sbom else None,
                    report.started_at.isoformat(),
                ),
            )
            # Save findings
            for f in report.findings:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO findings
                    (id, scan_id, title, description, severity, cvss_score, cve_id, package_name,
                     package_version, ecosystem, file_path, line_number, scanner, finding_status,
                     fixed_version, kev_status, epss_score, dependency_exposure, static_usage_evidence,
                     contextual_risk_score, policy_verdict, policy_reasons_json, evidence_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        f.id,
                        report.scan_id,
                        f.title,
                        f.description,
                        f.severity.value,
                        f.cvss_score,
                        f.cve_id,
                        f.package_name,
                        f.package_version,
                        f.ecosystem,
                        f.file_path,
                        f.line_number,
                        f.scanner,
                        f.finding_status.value,
                        f.fixed_version,
                        1 if f.kev_status else 0,
                        f.epss_score,
                        f.dependency_exposure,
                        1 if f.static_usage_evidence else 0,
                        f.contextual_risk_score,
                        f.policy_verdict.value,
                        json.dumps(f.policy_reasons),
                        json.dumps(f.evidence),
                    ),
                )
            conn.commit()

    # --- Approvals ---
    def save_approval(self, record: ApprovalRecord):
        with self.db.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO approvals
                (approval_id, repo_id, base_commit_sha, head_commit_sha, patch_hash, policy_version,
                 validation_profile, approver_id, approval_reason, created_at, expires_at, status,
                 revoked_at, revocation_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.approval_id,
                    record.repo_id,
                    record.base_commit_sha,
                    record.head_commit_sha,
                    record.patch_hash,
                    record.policy_version,
                    record.validation_profile,
                    record.approver_id,
                    record.approval_reason,
                    record.created_at.isoformat(),
                    record.expires_at.isoformat(),
                    record.status.value,
                    record.revoked_at.isoformat() if record.revoked_at else None,
                    record.revocation_reason,
                ),
            )
            conn.commit()

    def get_approval(self, approval_id: str) -> Optional[ApprovalRecord]:
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM approvals WHERE approval_id = ?;", (approval_id,))
            row = cursor.fetchone()
            if row:
                return ApprovalRecord(
                    approval_id=row["approval_id"],
                    repo_id=row["repo_id"],
                    base_commit_sha=row["base_commit_sha"],
                    head_commit_sha=row["head_commit_sha"],
                    patch_hash=row["patch_hash"],
                    policy_version=row["policy_version"],
                    validation_profile=row["validation_profile"],
                    approver_id=row["approver_id"],
                    approval_reason=row["approval_reason"],
                    created_at=row["created_at"],
                    expires_at=row["expires_at"],
                    status=ApprovalStatus(row["status"]),
                    revoked_at=row["revoked_at"],
                    revocation_reason=row["revocation_reason"],
                )
        return None

    # --- Validation Results ---
    def save_validation_result(self, res: VerificationGateResult, approval_id: str):
        with self.db.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO validation_results
                (case_id, approval_id, verified, approval_valid, test_suite_passed, security_fix_verified,
                 sbom_changes_json, remediation_summary, evidence_archive_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'));
                """,
                (
                    res.case_id,
                    approval_id,
                    1 if res.verified else 0,
                    1 if res.approval_valid else 0,
                    1 if res.test_suite_passed else 0,
                    1 if res.security_fix_verified else 0,
                    json.dumps(res.sbom_changes),
                    res.remediation_summary,
                    json.dumps(res.evidence_archive),
                ),
            )
            conn.commit()
