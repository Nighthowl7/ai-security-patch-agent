"""Deterministic policy engine enforcing security thresholds and verdicts."""

from typing import List, Tuple
from guardian.core.config import config
from guardian.core.models import Finding, FindingStatus, PolicyVerdict, Severity


class PolicyEngine:
    """Evaluates findings against strict deterministic security policies.

    POLICY VERDICTS:
    - BLOCK:
      1. Contextual risk score >= 70.0.
      2. Finding is actively listed on CISA KEV and has direct runtime exposure.
      3. Critical severity finding introduced in current commit/PR.
    - REVIEW:
      1. Contextual risk score >= 35.0 and < 70.0.
      2. Critical or high severity findings (critical is never ALLOW unless fixed).
      3. Medium severity finding with verified static usage.
      4. Any newly introduced finding not meeting BLOCK criteria.
    - ALLOW:
      1. Low / info findings with no active exploitation evidence.
      2. Pure dev/test dependency vulnerabilities with contextual score < 35.0.
      3. All resolved/fixed findings.
    """

    def __init__(
        self,
        block_threshold: float = config.block_threshold,
        review_threshold: float = config.review_threshold,
    ):
        self.block_threshold = block_threshold
        self.review_threshold = review_threshold

    def evaluate_finding(self, finding: Finding) -> PolicyVerdict:
        """Evaluates an individual finding and populates policy verdict and reasons."""
        reasons: List[str] = []

        if finding.finding_status == FindingStatus.FIXED:
            finding.policy_verdict = PolicyVerdict.ALLOW
            finding.policy_reasons = ["Vulnerability has been resolved in head commit."]
            return PolicyVerdict.ALLOW

        # Rule 1: High contextual risk score
        if finding.contextual_risk_score >= self.block_threshold:
            reasons.append(f"Contextual risk score {finding.contextual_risk_score} exceeds block threshold ({self.block_threshold})")

        # Rule 2: Weaponized KEV with direct exposure
        if finding.kev_status and finding.dependency_exposure == "direct":
            reasons.append("Vulnerability is actively exploited in the wild (CISA KEV) with direct exposure")

        # Rule 3: Critical newly introduced
        if (
            finding.severity == Severity.CRITICAL
            and finding.finding_status == FindingStatus.INTRODUCED
        ):
            reasons.append("Critical severity vulnerability introduced in this change")

        if reasons:
            finding.policy_verdict = PolicyVerdict.BLOCK
            finding.policy_reasons = reasons
            return PolicyVerdict.BLOCK

        # Review Rules
        if finding.contextual_risk_score >= self.review_threshold:
            reasons.append(f"Contextual risk score {finding.contextual_risk_score} exceeds review threshold ({self.review_threshold})")
        if finding.severity == Severity.CRITICAL:
            reasons.append("Critical severity vulnerability is never auto-allowed; requires security review")
        if finding.severity == Severity.HIGH:
            reasons.append("High severity vulnerability requires security review")
        if finding.finding_status == FindingStatus.INTRODUCED:
            reasons.append("New dependency vulnerability introduced in this commit")
        if finding.static_usage_evidence and finding.severity in (Severity.MEDIUM, Severity.HIGH):
            reasons.append("Direct static usage of vulnerable package found in repository code")

        if reasons:
            finding.policy_verdict = PolicyVerdict.REVIEW
            finding.policy_reasons = reasons
            return PolicyVerdict.REVIEW

        finding.policy_verdict = PolicyVerdict.ALLOW
        finding.policy_reasons = ["Low contextual risk; does not violate blocking or review policies"]
        return PolicyVerdict.ALLOW

    def evaluate_report(self, findings: List[Finding]) -> Tuple[PolicyVerdict, str]:
        """Evaluates aggregate verdict for a scan report."""
        if not findings:
            return PolicyVerdict.ALLOW, "No security findings detected."

        has_block = False
        has_review = False
        block_reasons = []

        for f in findings:
            verdict = self.evaluate_finding(f)
            if verdict == PolicyVerdict.BLOCK:
                has_block = True
                block_reasons.append(f"{f.id} (Score: {f.contextual_risk_score})")
            elif verdict == PolicyVerdict.REVIEW:
                has_review = True

        if has_block:
            summary = f"Blocked by {len(block_reasons)} finding(s): {', '.join(block_reasons[:3])}"
            return PolicyVerdict.BLOCK, summary

        if has_review:
            return PolicyVerdict.REVIEW, "Findings require security review before merging."

        return PolicyVerdict.ALLOW, "All findings passed policy checks."
