"""Listing the files that actually belong to a repository."""

import subprocess
from pathlib import Path
from typing import List, Optional

# Directories never treated as repository content when Git is unavailable.
_FALLBACK_SKIP_DIRS = {".git", ".venv", "venv", "env", "node_modules", "__pycache__", ".tox", "dist", "build"}


def list_git_files(repo_path: Path) -> Optional[List[str]]:
    """Files Git tracks plus untracked files it does not ignore, as POSIX paths
    relative to ``repo_path``. Returns None if ``repo_path`` is not a Git repo.

    ``core.fsmonitor=false`` stops a repository-local Git config from making Git
    run an arbitrary command: scanned code must never execute.
    """
    try:
        res = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "ls-files", "-z",
             "--cached", "--others", "--exclude-standard"],
            cwd=repo_path, capture_output=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    return [p for p in res.stdout.decode("utf-8", errors="surrogateescape").split("\0") if p]


def list_repo_files(repo_path: Path) -> List[str]:
    """Like list_git_files, but walks the folder (skipping common environment and
    build directories) when it is not a Git repository."""
    files = list_git_files(repo_path)
    if files is not None:
        return files
    result = []
    for path in repo_path.rglob("*"):
        rel = path.relative_to(repo_path)
        if any(part in _FALLBACK_SKIP_DIRS for part in rel.parts) or not path.is_file():
            continue
        result.append(rel.as_posix())
    return sorted(result)
