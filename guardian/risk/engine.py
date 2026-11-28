"""Contextual Risk Scoring Engine for vulnerability prioritization."""

from typing import TYPE_CHECKING, Any, Dict, List, Optional
from guardian.core.models import Finding, Severity

if TYPE_CHECKING:
    from guardian.risk.threat_intel import ThreatIntelService


class RiskEngine:
    """Calculates contextual risk score (0.0 - 100.0) based on observable factors.

    SCORING ASSUMPTIONS:
    1. Base Severity (CVSS or enum mapping):
       - Critical: 40 points base (CVSS 9.0-10.0)
       - High: 30 points base (CVSS 7.0-8.9)
       - Medium: 18 points base (CVSS 4.0-6.9)
       - Low: 8 points base (CVSS 0.1-3.9)
       - Info: 2 points base
    2. CISA Known Exploited Vulnerability (KEV), from the live CISA feed:
       - If listed on KEV (actively exploited in the wild): +25 points.
    3. EPSS (Exploit Prediction Scoring System), from the FIRST API:
       - Probability of exploitation in next 30 days: + (epss_score * 20) points.
       - Unknown EPSS adds nothing (no assumed default).
    4. Dependency Exposure Factor:
       - Direct runtime dependency: multiplier 1.0
       - Transitive runtime dependency: multiplier 0.75
       - Dev / test dependency: multiplier 0.40
    5. Static Usage Evidence:
       - Verified direct import or usage in repository source files: +15 points.
    6. Introduced in current PR/commit:
       - Regressions/new vulnerabilities in head commit: +5 points penalty.
    7. Confidence and Ranking Stability:
       - Deterministic rounding to 2 decimal places and stable tie-breaking.
    """

    def __init__(self, threat_intel: Optional["ThreatIntelService"] = None):
        """threat_intel supplies live CISA KEV / FIRST EPSS data. Without it,
        the kev_status / epss_score already on each finding are used as-is."""
        self.threat_intel = threat_intel
        self.last_summary: Dict[str, Any] = {}

    def apply_threat_intel(self, findings: List[Finding]) -> None:
        if not self.threat_intel:
            self.last_summary = {}
            return
        data, self.last_summary = self.threat_intel.lookup(f.cve_id for f in findings if f.cve_id)
        for f in findings:
            info = data.get((f.cve_id or "").upper())
            if not info:
                continue
            if info["kev"] is not None:
                f.kev_status = info["kev"]
            if info["epss"] is not None:
                f.epss_score = info["epss"]
            f.evidence["threat_intel"] = {
                "kev": info["kev"],  # None = KEV data unavailable
                "epss": info["epss"],  # None = no EPSS score / unavailable
                "epss_percentile": info["percentile"],
                "kev_status": self.last_summary["kev"]["status"],
                "epss_status": self.last_summary["epss"]["status"],
            }

    def evaluate_findings(self, findings: List[Finding]) -> List[Finding]:
        """Calculates risk score for each finding and ranks them stably."""
        self.apply_threat_intel(findings)
        for finding in findings:
            self.score_finding(finding)

        # Stable sort: highest contextual risk score first, then severity, then id
        sev_rank = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        findings.sort(
            key=lambda f: (
                round(f.contextual_risk_score, 2),
                sev_rank.get(f.severity, 0),
                f.id,
            ),
            reverse=True,
        )
        return findings

    def score_finding(self, finding: Finding) -> float:
        # 1. Base Score
        base_score = self._calculate_base_score(finding)

        # 2. CISA KEV (set by apply_threat_intel from live data)
        kev_bonus = 25.0 if finding.kev_status else 0.0

        # 3. EPSS probability (unknown = no bonus; never a guessed default)
        epss_bonus = min(20.0, finding.epss_score * 20.0) if finding.epss_score is not None else 0.0

        # 4. Exposure Multiplier
        exposure_mult = 1.0
        if finding.dependency_exposure == "transitive":
            exposure_mult = 0.75
        elif finding.dependency_exposure == "dev":
            exposure_mult = 0.40

        # 5. Static Usage Evidence
        usage_bonus = 15.0 if finding.static_usage_evidence else 0.0

        # 6. Status modifier
        status_bonus = 5.0 if finding.finding_status.value == "INTRODUCED" else 0.0

        # Calculate final contextual risk score
        raw_score = (base_score * exposure_mult) + kev_bonus + epss_bonus + usage_bonus + status_bonus
        final_score = max(0.0, min(100.0, round(raw_score, 2)))

        finding.contextual_risk_score = final_score
        finding.confidence = 0.95 if finding.static_usage_evidence else 0.80
        finding.ranking_stability = 1.0

        return final_score

    def _calculate_base_score(self, finding: Finding) -> float:
        if finding.cvss_score is not None:
            # Scale CVSS (0-10) to 0-40 points
            return min(40.0, (finding.cvss_score / 10.0) * 40.0)

        if finding.severity == Severity.CRITICAL:
            return 40.0
        elif finding.severity == Severity.HIGH:
            return 30.0
        elif finding.severity == Severity.MEDIUM:
            return 18.0
        elif finding.severity == Severity.LOW:
            return 8.0
        return 2.0
