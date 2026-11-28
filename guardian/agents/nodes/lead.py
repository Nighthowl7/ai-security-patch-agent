"""Lead agent: Rule-based deterministic coordinator."""

from typing import Dict, List
from guardian.agents.state import AgentWorkflowState, CaseItem, CaseKind, CaseStatus
from guardian.core.models import Finding
from guardian.remediation.dependency_fixer import is_dependency_case


def lead_node(state: AgentWorkflowState) -> Dict:
    """Lead coordinator: groups findings into cases and prioritizes them deterministically without LLM."""
    logs = list(state.logs)

    # If cases are not yet initialized, group and prioritize findings
    if not state.cases:
        cases: List[CaseItem] = []
        grouped: Dict[str, List[Finding]] = {}

        for f in state.findings:
            comp = f.package_name or (f.file_path or "general")
            if comp not in grouped:
                grouped[comp] = []
            grouped[comp].append(f)

        for comp, findings in grouped.items():
            max_risk = max((f.contextual_risk_score for f in findings), default=0.0)
            case_id = f"case-{comp.replace('/', '-').replace('.', '-')}"
            cases.append(
                CaseItem(
                    case_id=case_id,
                    component_name=comp,
                    findings=findings,
                    priority=max_risk,
                    kind=CaseKind.DEPENDENCY if is_dependency_case(findings) else CaseKind.CODE,
                    status=CaseStatus.PENDING,
                )
            )

        # Sort cases by priority descending (highest risk first)
        cases.sort(key=lambda c: c.priority, reverse=True)
        logs.append(f"Lead initialized {len(cases)} cases ranked by risk score.")

        return {
            "cases": cases,
            "current_case_idx": 0,
            "workflow_status": "INVESTIGATING" if cases else "COMPLETED",
            "logs": logs,
        }

    return {"logs": logs}
