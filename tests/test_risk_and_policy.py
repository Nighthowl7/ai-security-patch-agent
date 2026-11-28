"""Tests for Contextual Risk Engine and Policy Engine."""

from guardian.core.models import Finding, FindingStatus, PolicyVerdict, Severity
from guardian.risk.engine import RiskEngine
from guardian.risk.policy import PolicyEngine


def test_contextual_risk_scoring_weights():
    engine = RiskEngine()

    # 1. Base Low finding
    low_finding = Finding(
        id="LOW-1",
        title="Minor info leak",
        description="Low severity",
        severity=Severity.LOW,
        scanner="test",
        dependency_exposure="transitive",
    )
    engine.score_finding(low_finding)
    assert low_finding.contextual_risk_score < 30.0

    # 2. Critical finding that is on CISA KEV, with high EPSS and static usage.
    # (KEV/EPSS normally come from live data via ThreatIntelService; here they are inputs.)
    crit_finding = Finding(
        id="CRIT-1",
        title="Remote code execution in Log4j",
        description="Critical code execution",
        severity=Severity.CRITICAL,
        cve_id="CVE-2021-44228",
        scanner="test",
        dependency_exposure="direct",
        static_usage_evidence=True,
        kev_status=True,
        epss_score=0.97,
    )
    engine.score_finding(crit_finding)

    # 40 (base) + 25 (KEV) + EPSS (0.97 * 20 = 19.4) + 15 (usage) = 99.4
    assert crit_finding.contextual_risk_score == 99.4

    # 3. Unknown EPSS adds nothing (no assumed default)
    unknown = Finding(id="U-1", title="t", description="d", severity=Severity.MEDIUM, scanner="test")
    engine.score_finding(unknown)
    assert unknown.contextual_risk_score == 18.0


def test_policy_engine_verdicts():
    policy = PolicyEngine(block_threshold=70.0, review_threshold=35.0)

    # Block verdict
    crit = Finding(
        id="F-BLOCK",
        title="Critical RCE",
        description="Block this",
        severity=Severity.CRITICAL,
        scanner="test",
        contextual_risk_score=85.0,
        dependency_exposure="direct",
    )
    assert policy.evaluate_finding(crit) == PolicyVerdict.BLOCK

    # Review verdict
    med = Finding(
        id="F-REV",
        title="Medium vuln",
        description="Review this",
        severity=Severity.HIGH,
        scanner="test",
        contextual_risk_score=45.0,
    )
    assert policy.evaluate_finding(med) == PolicyVerdict.REVIEW

    # Allow verdict
    low = Finding(
        id="F-ALLOW",
        title="Minor doc warning",
        description="Allowed",
        severity=Severity.LOW,
        scanner="test",
        contextual_risk_score=10.0,
    )
    assert policy.evaluate_finding(low) == PolicyVerdict.ALLOW


def test_low_scoring_critical_is_never_allowed():
    policy = PolicyEngine(block_threshold=70.0, review_threshold=35.0)
    crit = Finding(
        id="F-CRIT-LOW",
        title="Critical CVE in transitive runtime",
        description="Low exposure but critical",
        severity=Severity.CRITICAL,
        scanner="test",
        contextual_risk_score=29.2,
        dependency_exposure="transitive",
        finding_status=FindingStatus.EXISTING,
    )
    assert policy.evaluate_finding(crit) == PolicyVerdict.REVIEW
    assert any("Critical severity" in r for r in crit.policy_reasons)

    crit.finding_status = FindingStatus.FIXED
    assert policy.evaluate_finding(crit) == PolicyVerdict.ALLOW


# --- Live threat-intel data (CISA KEV / FIRST EPSS) -------------------------

import pytest  # noqa: E402
from datetime import datetime  # noqa: E402
from guardian.persistence.database import DatabaseManager  # noqa: E402
from guardian.risk.threat_intel import ThreatIntelService  # noqa: E402


def _seeded_db(tmp_path):
    """A cache that looks like a previous successful download."""
    db = DatabaseManager(str(tmp_path / "ti.db"))
    now = datetime.utcnow().isoformat()
    with db.get_connection() as conn:
        conn.execute("INSERT INTO kev_entries (cve_id, vendor, product, date_added) VALUES "
                     "('CVE-2021-44228', 'Apache', 'Log4j2', '2021-12-10');")
        conn.execute("INSERT INTO threat_intel_meta VALUES ('cisa_kev', ?, 'live', '', 1);", (now,))
        conn.execute("INSERT INTO epss_scores VALUES ('CVE-2021-44228', 0.9, 0.99, '2026-11-27', ?);", (now,))
        conn.execute("INSERT INTO epss_scores VALUES ('CVE-2020-14343', NULL, NULL, NULL, ?);", (now,))
    return db


def test_threat_intel_uses_cached_data(tmp_path):
    engine = RiskEngine(ThreatIntelService(_seeded_db(tmp_path), mode="offline"))
    log4j = Finding(id="A", title="t", description="d", severity=Severity.CRITICAL, scanner="t",
                    cve_id="CVE-2021-44228", dependency_exposure="direct")
    pyyaml = Finding(id="B", title="t", description="d", severity=Severity.CRITICAL, scanner="t",
                     cve_id="CVE-2020-14343", dependency_exposure="direct")
    engine.evaluate_findings([log4j, pyyaml])

    assert engine.last_summary["kev"]["status"] == "cached"
    assert log4j.kev_status is True and log4j.epss_score == 0.9
    assert log4j.evidence["threat_intel"]["kev"] is True
    # Known not to be on KEV, and FIRST has no EPSS score for it: no bonus either way
    assert pyyaml.kev_status is False and pyyaml.epss_score is None
    assert pyyaml.evidence["threat_intel"]["kev"] is False
    assert pyyaml.contextual_risk_score == 40.0


def test_threat_intel_unavailable_is_reported_not_guessed(tmp_path):
    engine = RiskEngine(ThreatIntelService(DatabaseManager(str(tmp_path / "empty.db")), mode="offline"))
    f = Finding(id="A", title="t", description="d", severity=Severity.CRITICAL, scanner="t",
                cve_id="CVE-2021-44228", dependency_exposure="direct")
    engine.evaluate_findings([f])
    assert engine.last_summary["kev"]["status"] == "unavailable"
    assert engine.last_summary["epss"]["status"] == "unavailable"
    assert f.evidence["threat_intel"]["kev"] is None  # unknown, not "no"
    assert f.kev_status is False and f.epss_score is None
    assert f.contextual_risk_score == 40.0


@pytest.mark.live
def test_live_threat_intel_download(tmp_path):
    data, summary = ThreatIntelService(DatabaseManager(str(tmp_path / "live.db")), mode="online").lookup(
        ["CVE-2021-44228"]
    )
    assert summary["kev"]["status"] == "live" and summary["kev"]["entries"] > 1000
    assert data["CVE-2021-44228"]["kev"] is True
    assert data["CVE-2021-44228"]["epss"] > 0.5
