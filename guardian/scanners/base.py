"""Base interface for security and SBOM scanners."""

import shutil
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Optional, Tuple
from guardian.core.models import Finding, SBOMReport, ScannerStatus


def find_tool(name: str) -> Optional[str]:
    """Locate a scanner executable on PATH or next to the running interpreter.

    The second location covers pip-installed tools (e.g. zizmor) when Guardian is
    started via ``.venv/Scripts/python.exe`` without activating the virtualenv.
    """
    found = shutil.which(name)
    if found:
        return found
    return shutil.which(name, path=str(Path(sys.executable).parent))


def parse_anchore_version(output: str, fallback: str) -> str:
    """Extract 'Version: x.y.z' from `syft version` / `grype version` output."""
    for line in output.splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() == "version" and value.strip():
            return f"{fallback.split('-')[0]} {value.strip()}"
    return fallback


def relative_path(repo_path: Path, raw: Optional[str]) -> Optional[str]:
    """Normalize a scanner-reported path to a repo-relative POSIX path."""
    if not raw:
        return None
    candidate = Path(raw)
    try:
        return candidate.resolve().relative_to(repo_path.resolve()).as_posix()
    except (ValueError, OSError):
        # Tools like grype report paths rooted at the scan dir ("/app/requirements.txt").
        return raw.replace("\\", "/").lstrip("/")


class BaseScanner(ABC):
    """Abstract interface for all security scanners."""

    # Set by scan() when the native CLI was present but failed and the
    # built-in fallback was used instead; surfaced in ScannerStatus.
    last_error: Optional[str] = None

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the scanner."""
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """Check if native CLI tool is available in environment."""
        pass

    @abstractmethod
    def get_version(self) -> str:
        """Return the installed version of the scanner or fallback version."""
        pass

    @abstractmethod
    def scan(self, repo_path: Path) -> Tuple[List[Finding], List[SBOMReport]]:
        """Executes scan and returns unified findings and SBOM reports."""
        pass
