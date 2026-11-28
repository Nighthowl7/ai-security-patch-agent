"""LangGraph workflow for the Guardian agents.

Per case:
  AI enabled:   investigator -> verifier -> fixer -> gatekeeper
  AI disabled:  fixer -> gatekeeper  (dependency cases get a rule-based fix;
                code cases are skipped with a reason)

A case that fails (AI error), is rejected by the Verifier after retries, has
no available fix, or fails the Gatekeeper is recorded with a status and reason,
and the workflow moves on to the next case.
"""

from typing import Dict, Literal, Optional

from langgraph.graph import END, StateGraph

from guardian.agents.llm_service import LLMService
from guardian.agents.nodes.fixer import fixer_node
from guardian.agents.nodes.gatekeeper import gatekeeper_node
from guardian.agents.nodes.investigator import investigator_node
from guardian.agents.nodes.lead import lead_node
from guardian.agents.nodes.verifier import verifier_node
from guardian.agents.state import AgentWorkflowState, CaseKind, CaseStatus


def advance_or_finish_node(state: AgentWorkflowState) -> Dict:
    """Advances to the next case or finishes the workflow."""
    logs = list(state.logs)
    if state.current_case_idx < len(state.cases):
        case = state.cases[state.current_case_idx]
        if case.status == CaseStatus.REJECTED and state.current_verification and not state.current_verification.approved_for_fix:
            case.status_reason = case.status_reason or "Verifier did not approve a fix."
    next_idx = state.current_case_idx + 1
    reset = {
        "current_case_idx": next_idx,
        "current_evidence": None,
        "current_verification": None,
        "current_patch": None,
        "gatekeeper_result": None,
        "retries_count": 0,
        "case_failed": False,
    }
    if next_idx >= len(state.cases):
        logs.append("All cases processed. Workflow complete.")
        return {**reset, "workflow_status": "COMPLETED", "logs": logs}
    logs.append(f"Advancing to next case index {next_idx}/{len(state.cases)}")
    return {**reset, "logs": logs}


def retry_increment_node(state: AgentWorkflowState) -> Dict:
    logs = list(state.logs)
    new_retries = state.retries_count + 1
    logs.append(f"Retrying case {state.current_case_idx} (attempt {new_retries}/{state.max_retries})")
    return {"retries_count": new_retries, "logs": logs}


class AgentWorkflow:
    """Encapsulates the compiled LangGraph workflow."""

    def __init__(self, llm_service: Optional[LLMService] = None, use_ai: bool = True):
        self.llm = llm_service if llm_service is not None else LLMService()
        self.ai_enabled = bool(use_ai and self.llm.configured)
        self.graph = self._build_graph()

    def _build_graph(self):
        builder = StateGraph(AgentWorkflowState)

        builder.add_node("lead", lead_node)
        builder.add_node("investigator", lambda s: investigator_node(s, self.llm))
        builder.add_node("verifier", lambda s: verifier_node(s, self.llm))
        builder.add_node("fixer", lambda s: fixer_node(s, self.llm if self.ai_enabled else None))
        builder.add_node("gatekeeper", gatekeeper_node)
        builder.add_node("advance_or_finish", advance_or_finish_node)
        builder.add_node("retry_investigation", retry_increment_node)
        builder.add_node("retry_patch", retry_increment_node)
        builder.set_entry_point("lead")

        def first_step(state: AgentWorkflowState) -> str:
            return "investigator" if state.ai_enabled else "fixer"

        def route_after_lead(state: AgentWorkflowState) -> Literal["investigator", "fixer", "__end__"]:
            if not state.cases or state.current_case_idx >= len(state.cases):
                return END
            return first_step(state)

        def route_after_investigator(state: AgentWorkflowState) -> Literal["verifier", "advance_or_finish"]:
            return "advance_or_finish" if state.case_failed else "verifier"

        def route_after_verifier(
            state: AgentWorkflowState,
        ) -> Literal["fixer", "retry_investigation", "advance_or_finish"]:
            if state.case_failed:
                return "advance_or_finish"
            verif = state.current_verification
            if verif and verif.approved_for_fix:
                return "fixer"
            if state.retries_count < state.max_retries:
                return "retry_investigation"
            return "advance_or_finish"

        def route_after_fixer(state: AgentWorkflowState) -> Literal["gatekeeper", "advance_or_finish"]:
            return "gatekeeper" if state.current_patch is not None else "advance_or_finish"

        def route_after_gatekeeper(state: AgentWorkflowState) -> Literal["advance_or_finish", "retry_patch"]:
            gk = state.gatekeeper_result
            if gk and gk.passed:
                return "advance_or_finish"
            case = state.cases[state.current_case_idx]
            # Only an AI-written patch can improve on a retry; rule-based output would be identical.
            if case.kind == CaseKind.CODE and state.ai_enabled and state.retries_count < state.max_retries:
                return "retry_patch"
            return "advance_or_finish"

        def route_after_advance(state: AgentWorkflowState) -> Literal["investigator", "fixer", "__end__"]:
            if state.current_case_idx >= len(state.cases):
                return END
            return first_step(state)

        steps = {"investigator": "investigator", "fixer": "fixer", END: END}
        builder.add_conditional_edges("lead", route_after_lead, steps)
        builder.add_conditional_edges(
            "investigator", route_after_investigator,
            {"verifier": "verifier", "advance_or_finish": "advance_or_finish"},
        )
        builder.add_conditional_edges(
            "verifier", route_after_verifier,
            {"fixer": "fixer", "retry_investigation": "retry_investigation", "advance_or_finish": "advance_or_finish"},
        )
        builder.add_edge("retry_investigation", "investigator")
        builder.add_conditional_edges(
            "fixer", route_after_fixer, {"gatekeeper": "gatekeeper", "advance_or_finish": "advance_or_finish"}
        )
        builder.add_conditional_edges(
            "gatekeeper", route_after_gatekeeper,
            {"advance_or_finish": "advance_or_finish", "retry_patch": "retry_patch"},
        )
        builder.add_edge("retry_patch", "fixer")
        builder.add_conditional_edges("advance_or_finish", route_after_advance, steps)
        return builder.compile()

    def run(self, initial_state: AgentWorkflowState) -> AgentWorkflowState:
        """Executes the workflow and returns the final state, including real token usage."""
        initial_state.ai_enabled = self.ai_enabled
        # Each case takes at most ~12 graph steps (with retries); LangGraph's default limit is 25.
        limit = 50 + 15 * max(1, len(initial_state.findings))
        final_dict = self.graph.invoke(initial_state, config={"recursion_limit": limit})
        final_dict["token_usage"] = dict(self.llm.usage)
        final_dict["model_used"] = self.llm.last_model
        if not final_dict.get("cases"):
            final_dict["workflow_status"] = "COMPLETED"
        return AgentWorkflowState(**final_dict)
