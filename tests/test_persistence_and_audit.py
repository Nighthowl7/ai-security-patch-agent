"""Tests for Step 5: Persistence, audit ledger integrity, and token budget/caching."""

import sqlite3
import tempfile
from pathlib import Path
import pytest

from guardian.core.models import Finding, FindingStatus, PolicyVerdict, RepositoryInfo, RepositoryType, ScanReport, Severity
from guardian.persistence.database import DatabaseManager
from guardian.persistence.repository_store import PersistentStore
from guardian.persistence.audit import AuditLogger
from guardian.persistence.cache import CacheAndBudgetManager


@pytest.fixture
def temp_db():
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    db_mgr = DatabaseManager(db_path=tmp.name)
    yield db_mgr
    Path(tmp.name).unlink(missing_ok=True)


def test_sqlite_persistence_and_wal_mode(temp_db):
    with temp_db.get_connection() as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert mode.lower() == "wal"

    store = PersistentStore(temp_db)
    repo = RepositoryInfo(
        repo_id="repo-persist-1",
        name="test-repo",
        source_type=RepositoryType.LOCAL,
        source_uri="/path/to/repo",
        local_path="/path/to/repo",
        base_commit_sha="a" * 40,
        head_commit_sha="b" * 40,
    )
    store.save_repository(repo)

    retrieved = store.get_repository("repo-persist-1")
    assert retrieved is not None
    assert retrieved.name == "test-repo"
    assert retrieved.head_commit_sha == "b" * 40


def test_audit_chain_integrity_and_tamper_detection(temp_db):
    logger = AuditLogger(temp_db)

    # 1. Record series of events
    ev1 = logger.record_event("REPO_INGESTED", {"repo": "test-repo"})
    ev2 = logger.record_event("SCAN_RUN", {"findings": 3})
    ev3 = logger.record_event("APPROVAL_GRANTED", {"approver": "alice"})

    assert ev2["prev_hash"] == ev1["event_hash"]
    assert ev3["prev_hash"] == ev2["event_hash"]

    # 2. Verify clean chain integrity
    assert logger.verify_chain_integrity() is True

    # 3. Simulate unauthorized database tampering on event 2 payload
    with temp_db.get_connection() as conn:
        conn.execute("UPDATE audit_events SET payload_json = '{\"findings\": 0}' WHERE event_id = 2;")
        conn.commit()

    # Tampering must be detected immediately!
    assert logger.verify_chain_integrity() is False


def test_cache_and_token_budget_manager(temp_db):
    mgr = CacheAndBudgetManager(temp_db)

    # Cache bound to commit SHA
    mgr.store_cached_scan("repo-1", "sha-alpha", {"result": "ok"})
    # Matching commit SHA -> hit
    cached = mgr.get_cached_scan("repo-1", "sha-alpha")
    assert cached == {"result": "ok"}
    # Different commit SHA -> miss
    miss = mgr.get_cached_scan("repo-1", "sha-beta")
    assert miss is None

    # Token budget enforcement
    ok1 = mgr.check_and_update_budget("run-1", "deepseek-chat", tokens_consumed=5000, budget_limit=10000)
    assert ok1 is True

    # Exceeding budget limit
    ok2 = mgr.check_and_update_budget("run-1", "deepseek-chat", tokens_consumed=6000, budget_limit=10000)
    assert ok2 is False
