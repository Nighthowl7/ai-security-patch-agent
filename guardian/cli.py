"""CLI interface for Guardian AI Security Patch Agent."""

import argparse
import json
import sys
from pathlib import Path
from guardian.ingestion.repository import RepositoryIngestion
from guardian.scanners.runner import ScannerRunner
from guardian.agents.llm_service import LLMService
from guardian.agents.graph import AgentWorkflow
from guardian.agents.state import AgentWorkflowState
from guardian.validation.approval import ApprovalService
from guardian.validation.gate import DeterministicVerificationGate
from guardian.integrations.reports import ReportGenerator
from guardian.integrations.github import GitHubIntegration


def main():
    parser = argparse.ArgumentParser(
        prog="guardian",
        description="Guardian: AI Security Patch Agent CLI",
    )
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Scan a repository for security risks")
    scan_parser.add_argument("--repo", required=True, help="Path or URL of the repository")
    scan_parser.add_argument("--base-sha", help="Base commit SHA for differential scanning")
    scan_parser.add_argument("--format", choices=["text", "json", "html"], default="text")
    scan_parser.add_argument("--output", help="Output file path")

    # agent command
    agent_parser = subparsers.add_parser("agent", help="Run LangGraph AI patching agents")
    agent_parser.add_argument("--repo", required=True, help="Path of the repository")
    agent_parser.add_argument(
        "--no-ai", action="store_true",
        help="Do not call the AI even if an API key is set (rule-based dependency fixes only)",
    )

    # server command
    server_parser = subparsers.add_parser("server", help="Launch FastAPI server and dashboard")
    server_parser.add_argument("--port", type=int, default=8000)
    server_parser.add_argument("--host", default="0.0.0.0")

    args = parser.parse_args()

    if args.command == "scan":
        ingestor = RepositoryIngestion()
        if args.repo.startswith("http"):
            repo_info = ingestor.ingest_github(args.repo, base_sha=args.base_sha)
        else:
            repo_info = ingestor.ingest_local(args.repo, base_sha=args.base_sha)

        runner = ScannerRunner()
        report = runner.run_scan(repo_info)

        if args.format == "json":
            out_str = ReportGenerator.generate_json_report(report)
        elif args.format == "html":
            out_str = ReportGenerator.generate_html_report(report)
        else:
            out_str = f"Scan Report {report.scan_id}\nVerdict: {report.verdict.value} - {report.verdict_summary}\n"
            for f in report.findings:
                out_str += f"  [{f.severity.value}] {f.package_name or '-'}: {f.cve_id or f.id} (Risk: {f.contextual_risk_score})\n"

        if args.output:
            Path(args.output).write_text(out_str, encoding="utf-8")
            print(f"Report written to {args.output}")
        else:
            print(out_str)

    elif args.command == "agent":
        ingestor = RepositoryIngestion()
        repo_info = ingestor.ingest_local(args.repo)
        runner = ScannerRunner()
        report = runner.run_scan(repo_info)

        llm = LLMService()
        workflow = AgentWorkflow(llm_service=llm, use_ai=not args.no_ai)
        if workflow.ai_enabled:
            print("AI: " + ", ".join(f"{p['name']} ({p['model']})" for p in llm.status()["providers"]))
        elif args.no_ai:
            print("AI: switched off (--no-ai); rule-based dependency fixes only")
        else:
            print("AI: not configured (set GEMINI_API_KEY or DEEPSEEK_API_KEY in .env); rule-based fixes only")
        state = workflow.run(AgentWorkflowState(repo_info=repo_info, findings=report.findings))

        print(f"Agent Workflow Finished: {state.workflow_status}")
        print(f"Cases processed: {len(state.cases)} | Patches passing the Gatekeeper: "
              f"{sum(1 for g in state.gatekeeper_results.values() if g.passed)}")
        if state.ai_enabled:
            print(f"AI model: {state.model_used} | tokens: {state.token_usage['total_tokens']}")
        for case in state.cases:
            reason = f" - {case.status_reason}" if case.status_reason else ""
            print(f"  [{case.status.value}] {case.case_id} ({case.kind.value}){reason}")
        for cid, p in state.patches.items():
            gk = state.gatekeeper_results.get(cid)
            print(f"--- Patch for {cid} (SHA: {p.patch_hash[:12]}, by {p.generated_by}, "
                  f"gatekeeper {'passed' if gk and gk.passed else 'REJECTED'}) ---")
            print(p.diff_content)

    elif args.command == "server":
        import uvicorn
        uvicorn.run("guardian.api.app:app", host=args.host, port=args.port, reload=False)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
