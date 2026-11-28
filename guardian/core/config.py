"""Configuration management for Guardian.

Settings come from environment variables. A ``.env`` file in the project root
(or the current directory) is loaded first if present; real environment
variables always take priority over it. See ``.env.example`` for the names.
"""

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
for _env_file in (_PROJECT_ROOT / ".env", Path.cwd() / ".env"):
    if _env_file.is_file():
        load_dotenv(_env_file, override=False)


def _env_str(name: str, default: Optional[str] = None) -> Optional[str]:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return value.strip()


def _env_float(name: str, default: float) -> float:
    value = _env_str(name)
    if value is None:
        return default
    try:
        return float(value)
    except ValueError as e:
        raise ValueError(f"Environment variable {name} must be a number, got {value!r}") from e


@dataclass
class GuardianConfig:
    # Storage and paths
    db_path: str = field(default_factory=lambda: _env_str("GUARDIAN_DB_PATH", "guardian.db"))
    workdir: str = field(
        default_factory=lambda: _env_str(
            "GUARDIAN_WORKDIR", os.path.join(tempfile.gettempdir(), "guardian_work")
        )
    )

    # Policy thresholds (0.0 - 100.0)
    block_threshold: float = field(default_factory=lambda: _env_float("GUARDIAN_BLOCK_THRESHOLD", 70.0))
    review_threshold: float = field(default_factory=lambda: _env_float("GUARDIAN_REVIEW_THRESHOLD", 35.0))

    # Scanner timeouts in seconds
    scanner_timeout: int = 120

    # LLM settings. A provider is enabled only when its API key is set.
    primary_model: str = field(default_factory=lambda: _env_str("GUARDIAN_PRIMARY_MODEL", "deepseek-chat"))
    fallback_model: str = field(default_factory=lambda: _env_str("GUARDIAN_FALLBACK_MODEL", "gemini-3.5-flash"))
    deepseek_api_key: Optional[str] = field(default_factory=lambda: _env_str("DEEPSEEK_API_KEY"))
    gemini_api_key: Optional[str] = field(default_factory=lambda: _env_str("GEMINI_API_KEY"))
    # Gemini "thinking" level (minimal/low/medium/high; support varies by model).
    # Lower is faster and cheaper. Empty means the model's own default.
    gemini_thinking_level: Optional[str] = field(
        default_factory=lambda: _env_str("GUARDIAN_GEMINI_THINKING_LEVEL", "low")
    )
    llm_timeout_seconds: int = 120
    llm_max_attempts: int = 2  # per provider; a retry includes the validation error
    max_tokens_budget: int = 200000
    temperature: float = 0.2

    # Threat intelligence: "online" downloads CISA KEV / FIRST EPSS and caches
    # them in SQLite; "offline" never downloads and reports the data as unavailable.
    threat_intel_mode: str = field(default_factory=lambda: (_env_str("GUARDIAN_THREAT_INTEL", "online")).lower())
    threat_intel_refresh_hours: int = 24
    kev_feed_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    epss_api_url: str = "https://api.first.org/data/v1/epss"

    # Docker Sandbox Settings
    docker_image: str = field(default_factory=lambda: _env_str("GUARDIAN_SANDBOX_IMAGE", "python:3.9-slim"))
    sandbox_memory_limit: str = "512m"
    sandbox_cpu_limit: float = 1.0
    sandbox_timeout: int = 180
    allow_network_during_build: bool = False

    # Approval expiration in hours
    approval_validity_hours: int = 24


config = GuardianConfig()
