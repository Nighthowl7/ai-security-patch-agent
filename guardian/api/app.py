"""FastAPI application for Guardian AI Security Patch Agent."""

import json
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional

from guardian.core.config import config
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
    return {**LLMService().status(), "threat_intel_mode": config.threat_intel_mode}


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
    }


@app.post("/api/approvals/{approval_id}/decision", response_model=ApprovalRecord)
def approval_decision(approval_id: str, req: DecisionRequest):
    dec = req.decision.upper()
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


@app.get("/", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
def serve_dashboard():
    """Serves the rich interactive Guardian Security Dashboard with full React SPA UI."""
    return HTMLResponse("""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Guardian AI Security Patch Agent</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://unpkg.com/react@18/umd/react.production.min.js"></script>
  <script src="https://unpkg.com/react-dom@18/umd/react-dom.production.min.js"></script>
  <script src="https://unpkg.com/@babel/standalone/babel.min.js"></script>
</head>
<body class="bg-slate-900 text-slate-100 min-h-screen">
  <div id="root"></div>
  <script type="text/babel">
    const { useState, useEffect } = React;

    function App() {
      const [tab, setTab] = useState('repositories');
      const [repos, setRepos] = useState([]);
      const [currentScan, setCurrentScan] = useState(null);
      const [agentResult, setAgentResult] = useState(null);
      const [aiStatus, setAiStatus] = useState(null);
      const [useAi, setUseAi] = useState(true);
      const [audit, setAudit] = useState([]);
      const [loading, setLoading] = useState(false);
      const [statusMessage, setStatusMessage] = useState('');
      const [sourceType, setSourceType] = useState('AUTO');
      const [inputPath, setInputPath] = useState('');
      const [filterSev, setFilterSev] = useState('ALL');

      const refreshRepos = async () => {
        try {
          const res = await fetch('/api/repositories');
          const data = await res.json();
          setRepos(data);
        } catch(e) {}
      };

      const refreshAudit = async () => {
        try {
          const res = await fetch('/api/audit');
          const data = await res.json();
          setAudit(data);
        } catch(e) {}
      };

      useEffect(() => {
        refreshRepos();
        refreshAudit();
        fetch('/api/ai/status').then(r => r.json()).then(setAiStatus).catch(() => {});
      }, []);

      const handleAddRepo = async () => {
        const trimmed = inputPath.trim();
        if (!trimmed) {
          alert('Please enter a repository URL or local path.');
          return;
        }
        setLoading(true);
        setStatusMessage('Ingesting repository (cloning if remote GitHub repository)...');
        try {
          const res = await fetch('/api/repositories', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ source_type: sourceType, path_or_url: trimmed })
          });
          const data = await res.json();
          if (!res.ok) {
            alert('Failed to add repository: ' + (data.detail || JSON.stringify(data)));
          } else {
            await refreshRepos();
            await refreshAudit();
            setInputPath('');
          }
        } catch (e) {
          alert('Failed to add repository: ' + e);
        }
        setLoading(false);
        setStatusMessage('');
      };

      const handleScan = async (repoId) => {
        setLoading(true);
        try {
          const res = await fetch(`/api/scans?repo_id=${repoId}`, { method: 'POST' });
          const scan = await res.json();
          setCurrentScan(scan);
          setTab('findings');
          await refreshAudit();
        } catch(e) {
          alert('Scan failed: ' + e);
        }
        setLoading(false);
      };

      const handleDeleteRepo = async (repo) => {
        const note = repo.source_type === 'LOCAL'
          ? 'Your local folder will not be touched.'
          : 'Guardian\\'s downloaded copy will be deleted.';
        if (!confirm(`Remove "${repo.name}" and all its scans from Guardian?\\n${note}`)) return;
        setLoading(true);
        try {
          const res = await fetch(`/api/repositories/${encodeURIComponent(repo.repo_id)}`, { method: 'DELETE' });
          if (!res.ok) {
            const data = await res.json();
            alert('Failed to delete repository: ' + (data.detail || JSON.stringify(data)));
          } else {
            if (currentScan?.repo_info?.repo_id === repo.repo_id) {
              setCurrentScan(null);
              setAgentResult(null);
            }
            await refreshRepos();
            await refreshAudit();
          }
        } catch (e) {
          alert('Failed to delete repository: ' + e);
        }
        setLoading(false);
      };

      const handleRunAgents = async () => {
        if (!currentScan) return;
        const withAi = useAi && aiStatus?.configured;
        setLoading(true);
        setStatusMessage(withAi
          ? 'Running agents with real AI (each AI step can take up to a minute)...'
          : 'Running rule-based fixes (AI off)...');
        try {
          const res = await fetch(`/api/agents/run?scan_id=${currentScan.scan_id}&use_ai=${withAi ? 'true' : 'false'}`, { method: 'POST' });
          const data = await res.json();
          if (!res.ok) {
            alert('Agent run failed: ' + (data.detail || JSON.stringify(data)));
          } else {
            setAgentResult(data);
            setTab('agents');
            await refreshAudit();
          }
        } catch(e) {
          alert('Agent run failed: ' + e);
        }
        setLoading(false);
        setStatusMessage('');
      };

      const kevLabel = (f) => {
        const ti = f.evidence?.threat_intel;
        if (f.kev_status) return <span class="text-red-400 font-bold">🚨 Exploited</span>;
        if (!f.cve_id) return '—';
        if (!ti || ti.kev === null) return <span class="text-slate-500" title="CISA KEV data unavailable">Unknown</span>;
        return 'No';
      };

      const statusColor = (st) => ({
        GATEKEEPER_PASSED: 'text-emerald-400', GATEKEEPER_FAILED: 'text-red-400', FAILED: 'text-red-400',
        REJECTED: 'text-amber-400', NO_FIX_AVAILABLE: 'text-amber-400', SKIPPED: 'text-slate-400',
      }[st] || 'text-slate-300');

      const filteredFindings = currentScan?.findings?.filter(f => 
        filterSev === 'ALL' || f.severity === filterSev
      ) || [];

      return (
        <div class="max-w-7xl mx-auto p-6">
          <header class="flex justify-between items-center pb-6 border-b border-slate-800 mb-6">
            <div>
              <h1 class="text-3xl font-bold text-indigo-400 flex items-center gap-2">
                🛡️ Guardian AI Security Patch Agent
              </h1>
              <p class="text-slate-400 text-sm mt-1">Contextual Risk Engine, Multi-Role LangGraph Pipeline & Isolated Verification Gate</p>
            </div>
            {currentScan && (
              <div class="text-right">
                <span class="text-xs uppercase tracking-wider text-slate-400">Current Verdict</span>
                <div class={`text-lg font-bold ${currentScan.verdict === 'BLOCK' ? 'text-red-400' : currentScan.verdict === 'REVIEW' ? 'text-orange-400' : 'text-emerald-400'}`}>
                  {currentScan.verdict}
                </div>
              </div>
            )}
          </header>

          <nav class="flex space-x-4 mb-6 border-b border-slate-800">
            {['repositories', 'findings', 'sbom', 'agents', 'audit'].map(t => (
              <button 
                key={t}
                onClick={() => setTab(t)}
                class={`py-2 px-4 font-medium capitalize border-b-2 transition ${tab === t ? 'border-indigo-500 text-indigo-400' : 'border-transparent text-slate-400 hover:text-slate-200'}`}
              >
                {t}
              </button>
            ))}
          </nav>

          {loading && (
            <div class="p-4 bg-indigo-950 border border-indigo-700 rounded mb-6 text-indigo-200 flex items-center gap-3">
              <span class="animate-spin text-xl">⏳</span> {statusMessage || 'Processing request safely...'}
            </div>
          )}

          {tab === 'repositories' && (
            <div>
              <div class="bg-slate-800 p-6 rounded-lg mb-8 border border-slate-700">
                <h2 class="text-xl font-semibold mb-2">Add Local or Remote Repository</h2>
                <p class="text-sm text-slate-400 mb-4">Paste a GitHub repository URL (e.g. <code>https://github.com/we45/Vulnerable-Flask-App</code>), local directory path, or ZIP path.</p>
                <div class="flex flex-col md:flex-row gap-3">
                  <select
                    value={sourceType}
                    onChange={(e) => setSourceType(e.target.value)}
                    class="bg-slate-900 border border-slate-700 rounded px-3 py-2 text-white focus:outline-none focus:border-indigo-500 text-sm"
                  >
                    <option value="AUTO">✨ Auto Detect</option>
                    <option value="GITHUB">🌐 GitHub URL</option>
                    <option value="LOCAL">📁 Local Folder</option>
                    <option value="ZIP">📦 ZIP Archive</option>
                  </select>
                  <input 
                    type="text" 
                    placeholder={
                      sourceType === 'GITHUB' ? "https://github.com/owner/repo" :
                      sourceType === 'LOCAL' ? "/absolute/path/to/repo" :
                      sourceType === 'ZIP' ? "/path/to/archive.zip" :
                      "GitHub URL (e.g. https://github.com/we45/Vulnerable-Flask-App) or local path"
                    } 
                    value={inputPath}
                    onChange={(e) => setInputPath(e.target.value)}
                    class="flex-1 bg-slate-900 border border-slate-700 rounded px-4 py-2 text-white focus:outline-none focus:border-indigo-500 font-mono text-sm"
                  />
                  <button 
                    onClick={handleAddRepo}
                    disabled={loading}
                    class="bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-medium px-6 py-2 rounded transition whitespace-nowrap"
                  >
                    {loading ? "Adding..." : "Add Repository"}
                  </button>
                </div>
              </div>

              <h2 class="text-xl font-semibold mb-4">Ingested Repositories</h2>
              <div class="grid gap-4">
                {repos.map(r => (
                  <div key={r.repo_id} class="bg-slate-800 border border-slate-700 p-4 rounded-lg flex justify-between items-center">
                    <div>
                      <h3 class="font-bold text-lg text-white">{r.name}</h3>
                      <p class="text-xs text-slate-400">Path: {r.local_path} | Head: {r.head_commit_sha?.slice(0, 8)}</p>
                    </div>
                    <div class="flex gap-2">
                      <button
                        onClick={() => handleScan(r.repo_id)}
                        class="bg-emerald-600 hover:bg-emerald-500 text-white px-4 py-2 rounded font-medium text-sm transition"
                      >
                        Run Security Scan
                      </button>
                      <button
                        onClick={() => handleDeleteRepo(r)}
                        disabled={loading}
                        class="bg-slate-700 hover:bg-red-600 text-white px-4 py-2 rounded font-medium text-sm transition disabled:opacity-50"
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                ))}
                {repos.length === 0 && <p class="text-slate-500">No repositories added yet.</p>}
              </div>
            </div>
          )}

          {tab === 'findings' && (
            <div>
              <div class="flex justify-between items-center mb-4">
                <div class="flex items-center gap-4">
                  <h2 class="text-xl font-semibold">Normalized Security Findings ({filteredFindings.length})</h2>
                  <select 
                    value={filterSev}
                    onChange={(e) => setFilterSev(e.target.value)}
                    class="bg-slate-800 border border-slate-700 rounded px-3 py-1 text-sm text-slate-300"
                  >
                    <option value="ALL">All Severities</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>
                                {currentScan && (
                  <div class="flex items-center gap-4">
                    <span class="text-xs text-slate-400">
                      {aiStatus?.configured
                        ? <>AI: {aiStatus.providers.map(p => `${p.name} (${p.model})`).join(', ')}</>
                        : <>AI: not configured (rule-based fixes only)</>}
                    </span>
                    <label class={`text-sm flex items-center gap-2 ${aiStatus?.configured ? '' : 'opacity-50'}`}>
                      <input type="checkbox" checked={useAi && !!aiStatus?.configured}
                        disabled={!aiStatus?.configured} onChange={e => setUseAi(e.target.checked)} />
                      Use AI
                    </label>
                    <button
                      onClick={handleRunAgents}
                      disabled={loading}
                      class="bg-indigo-600 hover:bg-indigo-500 text-white px-5 py-2 rounded font-medium text-sm transition disabled:opacity-50"
                    >
                      Run Patch Pipeline
                    </button>
                  </div>
                )}
              </div>

              <div class="overflow-x-auto bg-slate-800 border border-slate-700 rounded-lg">
                <table class="w-full text-left text-sm">
                  <thead class="bg-slate-900/60 text-slate-400 border-b border-slate-700">
                    <tr>
                      <th class="p-3">ID / CVE</th>
                      <th class="p-3">Severity</th>
                      <th class="p-3">Component</th>
                      <th class="p-3">Risk Score</th>
                      <th class="p-3">KEV</th>
                      <th class="p-3">Exposure</th>
                      <th class="p-3">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.map(f => (
                      <tr key={f.id} class="border-b border-slate-700/50 hover:bg-slate-750">
                        <td class="p-3 font-mono text-xs text-indigo-300">{f.cve_id || f.id}</td>
                        <td class="p-3">
                          <span class={`px-2 py-0.5 rounded text-xs font-bold ${
                            f.severity === 'CRITICAL' ? 'bg-red-950 text-red-400 border border-red-800' :
                            f.severity === 'HIGH' ? 'bg-orange-950 text-orange-400 border border-orange-800' :
                            'bg-blue-950 text-blue-400 border border-blue-800'
                          }`}>
                            {f.severity}
                          </span>
                        </td>
                        <td class="p-3 font-medium">{f.package_name || '-'}</td>
                        <td class="p-3 font-bold text-white">{f.contextual_risk_score} / 100</td>
                        <td class="p-3">{kevLabel(f)}</td>
                        <td class="p-3 capitalize text-slate-400">{f.dependency_exposure}</td>
                        <td class="p-3"><span class="text-xs bg-slate-700 px-2 py-0.5 rounded">{f.finding_status}</span></td>
                      </tr>
                    ))}
                    {filteredFindings.length === 0 && (
                      <tr><td colspan="7" class="p-6 text-center text-slate-500">No findings detected or scan not run.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === 'sbom' && (
            <div>
              <h2 class="text-xl font-semibold mb-4">Software Bill of Materials (SBOM)</h2>
              <div class="bg-slate-800 border border-slate-700 rounded-lg p-4">
                <p class="text-sm text-slate-400 mb-4">Tool: {currentScan?.sbom?.tool || 'Syft'} | Components: {currentScan?.sbom?.components?.length || 0}</p>
                <div class="grid grid-cols-2 md:grid-cols-3 gap-3">
                  {currentScan?.sbom?.components?.map((c, i) => (
                    <div key={i} class="bg-slate-900 p-3 rounded border border-slate-700 text-xs">
                      <div class="font-bold text-white">{c.name}</div>
                      <div class="text-slate-400">Version: {c.version}</div>
                      <div class="text-slate-500 truncate">{c.purl}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {tab === 'agents' && (
            <div>
              <h2 class="text-xl font-semibold mb-4">Agent Workflow & Generated Patches</h2>
              {agentResult ? (
                <div class="space-y-6">
                  <p class="text-sm text-slate-400">
                    {agentResult.ai_enabled
                      ? `AI: ${agentResult.model_used || 'no successful AI call'} · ${agentResult.token_usage?.total_tokens ?? 0} tokens`
                      : 'AI was not used for this run: dependency cases got rule-based fixes; code cases were skipped.'}
                  </p>
                  <div class="bg-slate-800 border border-slate-700 rounded-lg overflow-x-auto">
                    <table class="w-full text-left text-sm">
                      <thead class="text-slate-400 border-b border-slate-700">
                        <tr><th class="p-3">Case</th><th class="p-3">Type</th><th class="p-3">Status</th><th class="p-3">Reason</th></tr>
                      </thead>
                      <tbody class="divide-y divide-slate-700">
                        {(agentResult.cases || []).map(c => (
                          <tr key={c.case_id}>
                            <td class="p-3 font-mono text-xs">{c.case_id}</td>
                            <td class="p-3">{c.kind}</td>
                            <td class={`p-3 font-bold ${statusColor(c.status)}`}>{c.status}</td>
                            <td class="p-3 text-xs text-slate-400">{c.status_reason || ''}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {Object.entries(agentResult.patches || {}).map(([cid, patch]) => {
                    const gk = agentResult.gatekeeper_results?.[cid];
                    return (
                    <div key={cid} class="bg-slate-800 border border-slate-700 rounded-lg p-6">
                      <div class="flex justify-between items-start mb-4">
                        <div>
                          <h3 class="text-lg font-bold text-white">{cid}</h3>
                          <p class="text-xs text-slate-400 font-mono mt-1">Patch SHA-256: {patch.patch_hash}</p>
                          <p class="text-xs text-slate-400 mt-1">
                            Written by: {patch.generated_by === 'rules' ? 'rules (scanner advisory data)' : patch.generated_by}
                            {' · '}{patch.ai_reviewed ? 'AI-reviewed' : 'not AI-reviewed'}
                          </p>
                        </div>
                        {gk?.passed
                          ? <span class="bg-emerald-950 text-emerald-400 border border-emerald-800 text-xs px-2 py-1 rounded">Gatekeeper Passed</span>
                          : <span class="bg-red-950 text-red-400 border border-red-800 text-xs px-2 py-1 rounded">Gatekeeper Rejected</span>}
                      </div>
                      <p class="text-sm text-slate-300 mb-3">{patch.explanation}</p>
                      {gk && !gk.passed && (
                        <ul class="text-xs text-red-300 list-disc ml-5 mb-3">{gk.violations.map((v, i) => <li key={i}>{v}</li>)}</ul>
                      )}
                      {patch.potential_regressions?.length > 0 && (
                        <ul class="text-xs text-amber-300 list-disc ml-5 mb-3">{patch.potential_regressions.map((r, i) => <li key={i}>{r}</li>)}</ul>
                      )}
                      <pre class="bg-slate-950 p-4 rounded text-xs font-mono text-emerald-300 overflow-x-auto mb-4 border border-slate-800">
                        {patch.diff_content}
                      </pre>
                    </div>
                  );})}
                </div>
              ) : (
                <p class="text-slate-500">Run the patch pipeline from the Findings tab.</p>
              )}
            </div>
          )}

          {tab === 'audit' && (
            <div>
              <h2 class="text-xl font-semibold mb-4">Chronological Audit Events</h2>
              <div class="bg-slate-800 border border-slate-700 rounded-lg divide-y divide-slate-700">
                {audit.slice().reverse().map((ev, i) => (
                  <div key={i} class="p-4 text-xs font-mono">
                    <span class="text-indigo-400 font-bold">[{ev.event_type}]</span> {JSON.stringify(ev)}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      );
    }

    ReactDOM.render(<App />, document.getElementById('root'));
  </script>
</body>
</html>
""")
