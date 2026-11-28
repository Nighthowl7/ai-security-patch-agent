"""Custom error definitions for Guardian."""


class GuardianError(Exception):
    """Base exception for all Guardian errors."""


class IngestionError(GuardianError):
    """Raised when repository fetching or validation fails."""


class ScannerError(GuardianError):
    """Raised when security scanners encounter an unrecoverable failure."""


class PolicyError(GuardianError):
    """Raised when policy evaluation fails."""


class GatekeeperError(GuardianError):
    """Raised when gatekeeper rules reject an agent patch or evidence."""


class ApprovalError(GuardianError):
    """Raised when approval is invalid, revoked, expired, or tampered."""


class SandboxError(GuardianError):
    """Raised when isolated docker or subprocess validation fails."""


class PersistenceError(GuardianError):
    """Raised on database or storage failures."""


class LLMError(GuardianError):
    """Raised when no configured AI provider returned a valid reply."""


class RemediationError(GuardianError):
    """Raised when a deterministic fix cannot be produced."""
