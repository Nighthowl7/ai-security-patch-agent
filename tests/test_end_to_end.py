"""Comprehensive end-to-end integration test covering all 5 steps."""

import hashlib
import json
from pathlib import Path
from guardian.core.models import Finding, FindingStatus, PolicyVerdict, RepositoryInfo, Severity
from guardian.ingestion.repository import RepositoryIngestion
from guardian.scanners.runner import ScannerRunner
from guardian.risk.engine import RiskEngine
from guardian.risk.policy import PolicyEngine
from guardian.agents.llm_service import LLMService
from guardian.agents.graph import AgentWorkflow
from guardian.agents.state import AgentWorkflowState, CaseStatus
from guardian.validation.approval import ApprovalService, ApprovalStatus
from guardian.validation.sandbox import SandboxRunner
from guardian.validation.gate import DeterministicVerificationGate
from guardian.integrations.reports import ReportGenerator
from guardian.integrations.github import GitHubIntegration
from guardian.persistence.database import DatabaseManager
from guardian.persistence.repository_store import PersistentStore
from guardian.persistence.audit import AuditLogger


def test_complete_end_to_end_pipeline(temp_repo, tmp_path):
    """Verifies complete workflow:

    1. Repository Ingestion ->
    2. Scanners & Unified Findings & SBOM ->
    3. Contextual Risk Ranking & Policy Verdict ->
    4. LangGraph Multi-Agent Workflow (Lead -> Investigator -> Verifier -> Fixer -> Gatekeeper) ->
    5. Cryptographic Human Approval ->
    6. Isolated Sandbox Execution (Baseline vs Candidate) ->
    7. Deterministic Verification Gate ->
    8. Report & PR Comment Generation ->
    9. SQLite Persistence & Tamper-Evident Audit Verification.
    """
    db_file = tmp_path / "e2e_guardian.db"
    db_mgr = DatabaseManager(db_path=str(db_file))
    store = PersistentStore(db_mgr)
    audit = AuditLogger(db_mgr)

    # --- STEP 1: Repository Ingestion & Scanners ---
    ingestor = RepositoryIngestion(base_workdir=str(tmp_path / "work"))
    repo_info = ingestor.ingest_local(str(temp_repo))
    store.save_repository(repo_info)
    audit.record_event("REPO_INGESTED", repo_info.model_dump(), repo_id=repo_info.repo_id)

    scanner_runner = ScannerRunner()
    scan_report = scanner_runner.run_scan(repo_info)
    store.save_scan(scan_report)
    audit.record_event("SCAN_COMPLETED", {"verdict": scan_report.verdict.value}, scan_id=scan_report.scan_id)

    assert scan_report.sbom is not None
    assert len(scan_report.findings) >= 2

    # Check risk scoring & policy
    pyyaml_finding = next((f for f in scan_report.findings if f.package_name == "pyyaml"), None)
    assert pyyaml_finding is not None
    # Critical CVE, direct dependency, imported by app.py. Tests run with threat
    # intel offline (no cache), so KEV status is unknown rather than guessed.
    assert pyyaml_finding.policy_verdict in (PolicyVerdict.REVIEW, PolicyVerdict.BLOCK)
    assert pyyaml_finding.static_usage_evidence is True
    assert scan_report.threat_intel["kev"]["status"] == "unavailable"
    assert scan_report.verdict in (PolicyVerdict.REVIEW, PolicyVerdict.BLOCK)

    # --- STEP 2: LangGraph Agent Workflow ---
    # Rule-based mode (no AI provider): dependency fixes come from scanner advisory data.
    workflow = AgentWorkflow(llm_service=LLMService.disabled())
    init_state = AgentWorkflowState(repo_info=repo_info, findings=scan_report.findings)
    final_agent_state = workflow.run(init_state)

    assert final_agent_state.workflow_status == "COMPLETED"
    assert len(final_agent_state.patches) >= 1
    case_id = next(c.case_id for c in final_agent_state.cases if c.component_name == "pyyaml")
    patch = final_agent_state.patches[case_id]
    gk = final_agent_state.gatekeeper_results[case_id]
    assert gk.passed is True, gk.violations
    assert patch.verified is False
    assert patch.generated_by == "rules"
    assert "-pyyaml==5.1" in patch.diff_content

    audit.record_event("AGENT_PATCH_PROPOSED", {"case_id": case_id, "patch_hash": patch.patch_hash})

    # --- STEP 3: Human Approval ---
    approval_svc = ApprovalService()
    appr = approval_svc.create_request(
        repo_id=repo_info.repo_id,
        base_commit_sha=repo_info.base_commit_sha,
        head_commit_sha=repo_info.head_commit_sha,
        patch_hash=patch.patch_hash,
    )
    store.save_approval(appr)

    # Approve patch
    approved_rec = approval_svc.approve(
        appr.approval_id, approver_id="lead-sec-engineer@corp.com", reason="Verified safe version upgrade"
    )
    store.save_approval(approved_rec)
    audit.record_event("APPROVAL_RECORDED", approved_rec.model_dump())

    # --- STEP 3 & 4: Sandbox & Verification Gate ---
    gate = DeterministicVerificationGate(approval_service=approval_svc)
    gate_result = gate.verify_patch(
        approval_id=appr.approval_id,
        repo_info=repo_info,
        patch=patch,
    )
    store.save_validation_result(gate_result, appr.approval_id)
    audit.record_event("VERIFICATION_GATE_FINISHED", gate_result.model_dump())

    assert gate_result.approval_valid is True
    assert gate_result.test_suite_passed is True

    # --- STEP 4: Developer Integration & Reports ---
    pr_comment = GitHubIntegration.create_pr_comment(scan_report, patches=final_agent_state.patches)
    assert "🛡️ Guardian Security Patch Agent Report" in pr_comment
    expected = {PolicyVerdict.BLOCK: ("BLOCKED", "failure"), PolicyVerdict.REVIEW: ("REQUIRES REVIEW", "pending")}
    label, state = expected[scan_report.verdict]
    assert label in pr_comment

    status_check = GitHubIntegration.create_status_check(scan_report.verdict)
    assert status_check["state"] == state

    json_report = ReportGenerator.generate_json_report(scan_report, final_agent_state.patches)
    html_report = ReportGenerator.generate_html_report(scan_report, final_agent_state.patches)
    assert "Guardian Security Report" in html_report
    assert "scan_report" in json.loads(json_report)

    # --- STEP 5: Persistence & Audit Chain Verification ---
    assert audit.verify_chain_integrity() is True
    events = audit.get_events()
    assert len(events) >= 5
