"""FastAPI application for Guardian AI Security Patch Agent."""

import json
from pathlib import Path
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional

from guardian.core.config import config
from guardian.core.errors import ApprovalError
from guardian.core.models import Finding, FindingStatus, PolicyVerdict, RepositoryInfo, ScanReport, Severity
from guardian.ingestion.repository import RepositoryIngestion
from guardian.scanners.runner import ScannerRunner
from guardian.agents.llm_service import LLMService
from guardian.agents.graph import AgentWorkflow
from guardian.agents.state import AgentWorkflowState, PatchProposal
from guardian.validation.approval import ApprovalRecord, ApprovalService, ApprovalStatus
from guardian.validation.gate import DeterministicVerificationGate, VerificationGateResult
from guardian.integrations.github import GitHubIntegration
from guardian.integrations.reports import ReportGenerator
from guardian.persistence.database import DatabaseManager
from guardian.persistence.repository_store import PersistentStore
from guardian.persistence.audit import AuditLogger
from guardian.persistence.cache import CacheAndBudgetManager

app = FastAPI(
    title="Guardian AI Security Patch Agent",
    description="Contextual Risk Engine, LangGraph Agents, Human Approval, and Isolated Sandbox Gate",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# SQLite Persistence and Audit
db_manager = DatabaseManager()
store = PersistentStore(db_manager)
audit_logger = AuditLogger(db_manager)
cache_manager = CacheAndBudgetManager(db_manager)

# In-memory fast cache
repositories: Dict[str, RepositoryInfo] = {}
scans: Dict[str, ScanReport] = {}
agent_states: Dict[str, AgentWorkflowState] = {}
verification_results: Dict[str, VerificationGateResult] = {}

approval_service = ApprovalService()
ingestor = RepositoryIngestion()
scanner_runner = ScannerRunner()
verification_gate = DeterministicVerificationGate(approval_service=approval_service)


@app.get("/healthz")
def health_check():
    """Production health check verifying database and system components."""
    is_audit_ok = audit_logger.verify_chain_integrity()
    return {
        "status": "healthy" if is_audit_ok else "degraded",
        "database": "connected",
        "audit_chain_valid": is_audit_ok,
    }


class AddRepoRequest(BaseModel):
    source_type: str  # "LOCAL", "GITHUB", "ZIP"
    path_or_url: str
    base_sha: Optional[str] = None
    branch: Optional[str] = None


class DecisionRequest(BaseModel):
    decision: str  # "APPROVE", "REJECT", "RISK_ACCEPT", "REVOKE"
    approver_id: str
    reason: str


class GateRunRequest(BaseModel):
    approval_id: str
    scan_id: str
    case_id: str


@app.post("/api/repositories", response_model=RepositoryInfo)
def add_repository(req: AddRepoRequest):
    try:
        source_type = req.source_type.upper()
        if source_type in ("AUTO", ""):
            trimmed = req.path_or_url.strip()
            if trimmed.startswith("http://") or trimmed.startswith("https://") or "github.com" in trimmed:
                source_type = "GITHUB"
            elif trimmed.endswith(".zip"):
                source_type = "ZIP"
            else:
                source_type = "LOCAL"

        if source_type == "LOCAL":
            repo_info = ingestor.ingest_local(req.path_or_url, base_sha=req.base_sha)
        elif source_type == "GITHUB":
            repo_info = ingestor.ingest_github(req.path_or_url, base_sha=req.base_sha, branch=req.branch)
        elif source_type == "ZIP":
            repo_info = ingestor.ingest_zip(req.path_or_url, base_sha=req.base_sha)
        else:
            raise HTTPException(status_code=400, detail="Invalid source_type. Use AUTO, LOCAL, GITHUB, or ZIP.")

        repositories[repo_info.repo_id] = repo_info
        store.save_repository(repo_info)
        audit_logger.record_event(
            event_type="REPOSITORY_ADDED",
            repo_id=repo_info.repo_id,
            payload={"name": repo_info.name, "source": req.path_or_url},
        )
        return repo_info
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/repositories", response_model=List[RepositoryInfo])
def list_repositories():
    persisted = store.list_repositories()
    for r in persisted:
        if r.repo_id not in repositories:
            repositories[r.repo_id] = r
    return list(repositories.values())


@app.delete("/api/repositories/{repo_id}")
def delete_repository(repo_id: str):
    repo = repositories.get(repo_id) or store.get_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=404, detail="Repository not found")

    store.delete_repository(repo_id)
    repositories.pop(repo_id, None)
    removed_scans = [sid for sid, s in scans.items() if s.repo_info.repo_id == repo_id]
    for sid in removed_scans:
        scans.pop(sid, None)
        state = agent_states.pop(sid, None)
        if state:
            for case_id in state.patches:
                verification_results.pop(case_id, None)

    try:
        workspace_removed = ingestor.remove_workspace(repo)
    except OSError as e:
        # The record is already gone; report the leftover directory instead of failing.
        workspace_removed = False
        audit_logger.record_event(
            event_type="REPOSITORY_WORKSPACE_CLEANUP_FAILED",
            repo_id=repo_id,
            payload={"path": repo.local_path, "error": str(e)},
        )

    audit_logger.record_event(
        event_type="REPOSITORY_DELETED",
        repo_id=repo_id,
        payload={"name": repo.name, "source": repo.source_uri, "workspace_removed": workspace_removed},
    )
    return {"repo_id": repo_id, "deleted": True, "workspace_removed": workspace_removed}


@app.post("/api/scans", response_model=ScanReport)
def trigger_scan(repo_id: str):
    if repo_id not in repositories:
        # The in-memory cache is empty after a restart; fall back to SQLite.
        persisted = store.get_repository(repo_id)
        if persisted is None:
            raise HTTPException(status_code=404, detail="Repository not found")
        repositories[repo_id] = persisted
    repo = repositories[repo_id]

    report = scanner_runner.run_scan(repo)
    scans[report.scan_id] = report
    store.save_scan(report)
    cache_manager.store_cached_scan(repo.repo_id, repo.head_commit_sha, report.model_dump())

    audit_logger.record_event(
        event_type="SCAN_COMPLETED",
        scan_id=report.scan_id,
        repo_id=repo_id,
        payload={"findings_count": len(report.findings), "verdict": report.verdict.value},
    )
    return report


@app.get("/api/scans/{scan_id}", response_model=ScanReport)
def get_scan(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scans[scan_id]


@app.get("/api/scans/{scan_id}/findings", response_model=List[Finding])
def get_findings(
    scan_id: str,
    severity: Optional[Severity] = None,
    status: Optional[FindingStatus] = None,
    min_risk: Optional[float] = None,
):
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = scans[scan_id].findings

    if severity:
        findings = [f for f in findings if f.severity == severity]
    if status:
        findings = [f for f in findings if f.finding_status == status]
    if min_risk is not None:
        findings = [f for f in findings if f.contextual_risk_score >= min_risk]
    return findings


@app.get("/api/ai/status")
def ai_status():
    """Which AI providers are configured (names and models only, never keys)."""
    return {
        **LLMService().status(),
        "threat_intel_mode": config.threat_intel_mode,
        # "host" means sandbox tests run directly on this machine (see README Limitations)
        "sandbox": "docker" if verification_gate.sandbox_runner.docker_available else "host",
    }


@app.post("/api/agents/run", response_model=Dict[str, Any])
def run_agent_workflow(scan_id: str, use_ai: bool = True):
    """Runs the agent pipeline. With use_ai=true and an API key configured, the
    Investigator/Verifier (and Fixer for code changes) call the real AI.
    Otherwise only rule-based dependency fixes are produced."""
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans[scan_id]

    workflow = AgentWorkflow(llm_service=LLMService(), use_ai=use_ai)
    init_state = AgentWorkflowState(repo_info=scan.repo_info, findings=scan.findings)
    final_state = workflow.run(init_state)
    agent_states[scan_id] = final_state

    # Create pending approvals only for patches that passed the Gatekeeper
    created_approvals = []
    approvals_by_case: Dict[str, str] = {}
    for cid, patch in final_state.patches.items():
        gk = final_state.gatekeeper_results.get(cid)
        if gk and gk.passed:
            appr = approval_service.create_request(
                repo_id=scan.repo_info.repo_id,
                base_commit_sha=scan.repo_info.base_commit_sha,
                head_commit_sha=scan.repo_info.head_commit_sha,
                patch_hash=patch.patch_hash,
            )
            created_approvals.append(appr.approval_id)
            approvals_by_case[cid] = appr.approval_id

    audit_logger.record_event(
        event_type="AGENT_WORKFLOW_COMPLETED",
        scan_id=scan_id,
        payload={
            "ai_enabled": final_state.ai_enabled,
            "model_used": final_state.model_used,
            "token_usage": final_state.token_usage,
            "cases_count": len(final_state.cases),
            "case_statuses": {c.case_id: c.status.value for c in final_state.cases},
            "patches_count": len(final_state.patches),
            "created_approvals": created_approvals,
        },
    )

    return {
        "scan_id": scan_id,
        "status": final_state.workflow_status,
        "ai_enabled": final_state.ai_enabled,
        "model_used": final_state.model_used,
        "token_usage": final_state.token_usage,
        "cases": [c.model_dump(mode="json") for c in final_state.cases],
        "patches": {k: p.model_dump(mode="json") for k, p in final_state.patches.items()},
        "gatekeeper_results": {k: g.model_dump(mode="json") for k, g in final_state.gatekeeper_results.items()},
        "evidence": {k: e.model_dump(mode="json") for k, e in final_state.evidence_packets.items()},
        "verification": {k: v.model_dump(mode="json") for k, v in final_state.verification_reports.items()},
        "created_approvals": created_approvals,
        "approvals": approvals_by_case,
    }


@app.post("/api/approvals/{approval_id}/decision", response_model=ApprovalRecord)
def approval_decision(approval_id: str, req: DecisionRequest):
    dec = req.decision.upper()
    if not req.approver_id.strip() or not req.reason.strip():
        raise HTTPException(status_code=400, detail="approver_id and reason are required")
    try:
        rec = _apply_decision(approval_id, dec, req)
    except ApprovalError as e:
        raise HTTPException(status_code=400, detail=str(e))

    audit_logger.record_event(
        event_type="APPROVAL_DECISION",
        payload={
            "approval_id": approval_id,
            "status": rec.status.value,
            "approver": req.approver_id,
            "reason": req.reason,
        },
    )
    store.save_approval(rec)
    return rec


def _apply_decision(approval_id: str, dec: str, req: DecisionRequest) -> ApprovalRecord:
    if dec == "APPROVE":
        rec = approval_service.approve(approval_id, req.approver_id, req.reason)
    elif dec == "REJECT":
        rec = approval_service.reject(approval_id, req.approver_id, req.reason)
    elif dec == "RISK_ACCEPT":
        rec = approval_service.accept_risk(approval_id, req.approver_id, req.reason)
    elif dec == "REVOKE":
        rec = approval_service.revoke(approval_id, req.reason)
    else:
        raise HTTPException(status_code=400, detail="Invalid decision")
    return rec


@app.post("/api/validation/run", response_model=VerificationGateResult)
def run_validation_gate(req: GateRunRequest):
    if req.scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans[req.scan_id]
    ag_state = agent_states.get(req.scan_id)
    if not ag_state or req.case_id not in ag_state.patches:
        raise HTTPException(status_code=404, detail="Patch not found for case")

    patch = ag_state.patches[req.case_id]
    res = verification_gate.verify_patch(
        approval_id=req.approval_id,
        repo_info=scan.repo_info,
        patch=patch,
    )
    verification_results[req.case_id] = res
    store.save_validation_result(res, req.approval_id)

    audit_logger.record_event(
        event_type="VERIFICATION_GATE_RUN",
        scan_id=req.scan_id,
        payload={
            "case_id": req.case_id,
            "verified": res.verified,
            "test_suite_passed": res.test_suite_passed,
            "security_fix_verified": res.security_fix_verified,
        },
    )
    return res


@app.get("/api/audit")
def get_audit_trail():
    return audit_logger.get_events()


@app.get("/api/reports/{scan_id}/html", response_class=HTMLResponse)
def get_html_report(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans[scan_id]
    ag_state = agent_states.get(scan_id)
    patches = ag_state.patches if ag_state else None
    return HTMLResponse(ReportGenerator.generate_html_report(scan, patches, verification_results))


@app.get("/api/reports/{scan_id}/json")
def get_json_report(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = scans[scan_id]
    ag_state = agent_states.get(scan_id)
    patches = ag_state.patches if ag_state else None
    return JSONResponse(content=json.loads(ReportGenerator.generate_json_report(scan, patches, verification_results)))


_DASHBOARD_FILE = Path(__file__).parent / "static" / "dashboard.html"


@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
def serve_dashboard():
    """Serves the dashboard single-page app (React + Tailwind, guardian/api/static/dashboard.html)."""
    return HTMLResponse(_DASHBOARD_FILE.read_text(encoding="utf-8"))
