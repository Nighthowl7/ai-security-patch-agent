"""Tests for Step 3: Human approval, isolated sandbox, and deterministic verification gate."""

import hashlib
from datetime import datetime, timedelta
import pytest
from guardian.core.models import RepositoryInfo, RepositoryType
from guardian.agents.state import PatchProposal
from guardian.validation.approval import ApprovalRecord, ApprovalService, ApprovalStatus
from guardian.validation.sandbox import SandboxRunner
from guardian.validation.gate import DeterministicVerificationGate


def test_approval_lifecycle_and_hash_binding():
    svc = ApprovalService()
    patch_diff = "--- a/req.txt\n+++ b/req.txt\n@@ -1,1 +1,1 @@\n-old\n+new\n"
    patch_hash = hashlib.sha256(patch_diff.encode("utf-8")).hexdigest()
    base_sha = "1" * 40
    head_sha = "2" * 40

    # 1. Create request
    record = svc.create_request(
        repo_id="repo-123",
        base_commit_sha=base_sha,
        head_commit_sha=head_sha,
        patch_hash=patch_hash,
    )
    assert record.status == ApprovalStatus.PENDING

    # 2. Approve
    approved = svc.approve(record.approval_id, approver_id="alice@security.team", reason="Approved fix")
    assert approved.status == ApprovalStatus.APPROVED

    # Check validity with matching parameters
    valid, msg = svc.check_validity(
        approval_id=record.approval_id,
        current_patch_hash=patch_hash,
        head_commit_sha=head_sha,
        base_commit_sha=base_sha,
    )
    assert valid is True

    # 3. Check invalidation if patch changes
    tampered_hash = hashlib.sha256(b"tampered content").hexdigest()
    valid_tampered, msg_tampered = svc.check_validity(
        approval_id=record.approval_id,
        current_patch_hash=tampered_hash,
        head_commit_sha=head_sha,
        base_commit_sha=base_sha,
    )
    assert valid_tampered is False
    assert "Patch has changed" in msg_tampered

    # 4. Check revocation
    svc.revoke(record.approval_id, reason="Emergency rollback")
    valid_revoked, msg_revoked = svc.check_validity(
        approval_id=record.approval_id,
        current_patch_hash=patch_hash,
        head_commit_sha=head_sha,
        base_commit_sha=base_sha,
    )
    assert valid_revoked is False
    assert "revoked" in msg_revoked


def test_approval_expiration():
    svc = ApprovalService()
    record = svc.create_request(
        repo_id="repo-123",
        base_commit_sha="1" * 40,
        head_commit_sha="2" * 40,
        patch_hash="abc",
        validity_hours=-1,  # Already expired in the past
    )
    assert record.expires_at < datetime.utcnow()

    valid, msg = svc.check_validity(
        approval_id=record.approval_id,
        current_patch_hash="abc",
        head_commit_sha="2" * 40,
        base_commit_sha="1" * 40,
    )
    assert valid is False
    assert "expired" in msg.lower()


def test_sandbox_runner_and_verification_gate(temp_repo):
    repo_info = RepositoryInfo(
        repo_id="test-repo",
        name="test-repo",
        source_type=RepositoryType.LOCAL,
        source_uri=str(temp_repo),
        local_path=str(temp_repo),
        base_commit_sha="a" * 40,
        head_commit_sha="b" * 40,
    )

    # Valid patch upgrading pyyaml, built from the file's real bytes (keeps its line endings)
    from guardian.remediation.diff import make_unified_diff
    req = (temp_repo / "requirements.txt").read_bytes().decode("utf-8")
    patch_diff = make_unified_diff("requirements.txt", req, req.replace("pyyaml==5.1", "pyyaml>=6.0.1"))
    patch_hash = hashlib.sha256(patch_diff.encode("utf-8")).hexdigest()

    patch = PatchProposal(
        case_id="case-pyyaml",
        diff_content=patch_diff,
        patch_hash=patch_hash,
        modified_files=["requirements.txt"],
        explanation="Upgraded pyyaml to fix CVE-2020-14343",
        verified=False,
    )

    approval_svc = ApprovalService()
    appr = approval_svc.create_request(
        repo_id="test-repo",
        base_commit_sha="a" * 40,
        head_commit_sha="b" * 40,
        patch_hash=patch_hash,
    )
    approval_svc.approve(appr.approval_id, approver_id="sec-lead", reason="Verified safe version bump")

    gate = DeterministicVerificationGate(approval_service=approval_svc)
    result = gate.verify_patch(approval_id=appr.approval_id, repo_info=repo_info, patch=patch)

    assert result.approval_valid is True
    assert result.patch_hash_matched is True
    assert result.test_suite_passed is True
    assert "Both are evaluated and reported separately" in result.disclaimer
