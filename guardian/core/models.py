"""Core data models and schemas for Guardian."""

from __future__ import annotations
import enum
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingStatus(str, enum.Enum):
    INTRODUCED = "INTRODUCED"
    EXISTING = "EXISTING"
    FIXED = "FIXED"


class PolicyVerdict(str, enum.Enum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class RepositoryType(str, enum.Enum):
    LOCAL = "LOCAL"
    GITHUB = "GITHUB"
    ZIP = "ZIP"


class RepositoryInfo(BaseModel):
    repo_id: str
    name: str
    source_type: RepositoryType
    source_uri: str
    local_path: str
    base_commit_sha: str
    head_commit_sha: str
    branch: Optional[str] = "main"
    ingested_at: datetime = Field(default_factory=datetime.utcnow)


class SBOMComponent(BaseModel):
    name: str
    version: str
    type: str = "library"
    purl: Optional[str] = None
    licenses: List[str] = Field(default_factory=list)
    file_paths: List[str] = Field(default_factory=list)


class SBOMReport(BaseModel):
    format: str = "CycloneDX-JSON"
    tool: str = "syft"
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    components: List[SBOMComponent] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    description: str
    severity: Severity
    cvss_score: Optional[float] = None
    cve_id: Optional[str] = None
    package_name: Optional[str] = None
    package_version: Optional[str] = None
    ecosystem: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    scanner: str  # syft, osv-scanner, grype, zizmor, fallback
    finding_status: FindingStatus = FindingStatus.EXISTING
    fixed_version: Optional[str] = None
    evidence: Dict[str, Any] = Field(default_factory=dict)

    # Contextual Risk Engine Fields
    kev_status: bool = False
    epss_score: Optional[float] = None
    dependency_exposure: str = "unknown"  # direct, transitive, dev, unknown
    static_usage_evidence: bool = False
    contextual_risk_score: float = 0.0
    confidence: float = 1.0
    ranking_stability: float = 1.0
    policy_verdict: PolicyVerdict = PolicyVerdict.REVIEW
    policy_reasons: List[str] = Field(default_factory=list)


class ScannerStatus(BaseModel):
    scanner_name: str
    available: bool
    version: Optional[str] = None
    error_message: Optional[str] = None
    duration_seconds: float = 0.0


class ScanReport(BaseModel):
    scan_id: str
    repo_info: RepositoryInfo
    started_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    scanner_statuses: List[ScannerStatus] = Field(default_factory=list)
    sbom: Optional[SBOMReport] = None
    findings: List[Finding] = Field(default_factory=list)
    verdict: PolicyVerdict = PolicyVerdict.REVIEW
    verdict_summary: str = ""
    # Where exploit data came from and whether it was live, cached or unavailable.
    threat_intel: Dict[str, Any] = Field(default_factory=dict)
