"""SQLite database manager with WAL mode, schema definitions, and migrations."""

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional
from guardian.core.config import config


class _ClosingConnection(sqlite3.Connection):
    """sqlite3's own context manager only commits/rolls back and leaves the
    connection open. Leaked connections keep the database file locked, which on
    Windows prevents it from being deleted. Close on exit as well."""

    def __exit__(self, exc_type, exc, tb):
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()


class DatabaseManager:
    """Manages SQLite connection, transactions, and schema creation."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or config.db_path
        self._init_db()

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, factory=_ClosingConnection)
        conn.row_factory = sqlite3.Row
        # Enable WAL mode for high concurrency and foreign keys
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self):
        with self.get_connection() as conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS repositories (
                repo_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                source_type TEXT NOT NULL,
                source_uri TEXT NOT NULL,
                local_path TEXT NOT NULL,
                base_commit_sha TEXT NOT NULL,
                head_commit_sha TEXT NOT NULL,
                branch TEXT,
                ingested_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                repo_id TEXT NOT NULL,
                verdict TEXT NOT NULL,
                verdict_summary TEXT,
                scanner_statuses_json TEXT,
                sbom_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (repo_id) REFERENCES repositories(repo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS findings (
                id TEXT NOT NULL,
                scan_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT NOT NULL,
                cvss_score REAL,
                cve_id TEXT,
                package_name TEXT,
                package_version TEXT,
                ecosystem TEXT,
                file_path TEXT,
                line_number INTEGER,
                scanner TEXT NOT NULL,
                finding_status TEXT NOT NULL,
                fixed_version TEXT,
                kev_status INTEGER NOT NULL DEFAULT 0,
                epss_score REAL,
                dependency_exposure TEXT,
                static_usage_evidence INTEGER NOT NULL DEFAULT 0,
                contextual_risk_score REAL NOT NULL DEFAULT 0.0,
                policy_verdict TEXT NOT NULL,
                policy_reasons_json TEXT,
                evidence_json TEXT,
                PRIMARY KEY (id, scan_id),
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS evidence_packets (
                case_id TEXT NOT NULL,
                scan_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                vulnerable_symbol TEXT,
                root_cause TEXT NOT NULL,
                benign_alternatives_json TEXT,
                snippets_json TEXT,
                confidence REAL NOT NULL,
                reasoning TEXT,
                PRIMARY KEY (case_id, scan_id),
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS agent_states (
                scan_id TEXT PRIMARY KEY,
                workflow_status TEXT NOT NULL,
                model_used TEXT NOT NULL,
                token_usage_json TEXT NOT NULL,
                logs_json TEXT,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS patches (
                case_id TEXT NOT NULL,
                scan_id TEXT NOT NULL,
                patch_hash TEXT NOT NULL,
                diff_content TEXT NOT NULL,
                modified_files_json TEXT NOT NULL,
                explanation TEXT,
                potential_regressions_json TEXT,
                verified INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (case_id, scan_id),
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                repo_id TEXT NOT NULL,
                base_commit_sha TEXT NOT NULL,
                head_commit_sha TEXT NOT NULL,
                patch_hash TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                validation_profile TEXT NOT NULL,
                approver_id TEXT,
                approval_reason TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL,
                revoked_at TEXT,
                revocation_reason TEXT,
                FOREIGN KEY (repo_id) REFERENCES repositories(repo_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS validation_results (
                case_id TEXT NOT NULL,
                approval_id TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
                approval_valid INTEGER NOT NULL DEFAULT 0,
                test_suite_passed INTEGER NOT NULL DEFAULT 0,
                security_fix_verified INTEGER NOT NULL DEFAULT 0,
                sbom_changes_json TEXT,
                remediation_summary TEXT,
                evidence_archive_json TEXT,
                created_at TEXT NOT NULL,
                PRIMARY KEY (case_id, approval_id),
                FOREIGN KEY (approval_id) REFERENCES approvals(approval_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                event_type TEXT NOT NULL,
                repo_id TEXT,
                scan_id TEXT,
                payload_json TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cache_records (
                cache_key TEXT PRIMARY KEY,
                repo_sha TEXT NOT NULL,
                data_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS kev_entries (
                cve_id TEXT PRIMARY KEY,
                vendor TEXT,
                product TEXT,
                date_added TEXT,
                known_ransomware TEXT
            );

            CREATE TABLE IF NOT EXISTS epss_scores (
                cve_id TEXT PRIMARY KEY,
                epss REAL,            -- NULL: FIRST has no score for this CVE
                percentile REAL,
                score_date TEXT,
                fetched_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threat_intel_meta (
                source TEXT PRIMARY KEY,
                fetched_at TEXT,
                status TEXT NOT NULL,
                detail TEXT,
                entries INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS token_budgets (
                budget_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                model_name TEXT NOT NULL,
                tokens_consumed INTEGER NOT NULL,
                budget_limit INTEGER NOT NULL,
                timestamp TEXT NOT NULL
            );
            """)
