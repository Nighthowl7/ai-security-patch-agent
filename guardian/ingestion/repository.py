"""Safe repository ingestion and commit resolution."""

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path
from typing import Optional, Tuple
from guardian.core.config import config
from guardian.core.errors import IngestionError
from guardian.core.models import RepositoryInfo, RepositoryType


class RepositoryIngestion:
    """Safely ingests repositories from GitHub URLs, local paths, or ZIP archives."""

    def __init__(self, base_workdir: Optional[str] = None):
        # Always resolve to an absolute path. On Windows a drive-less path such as
        # "\tmp\guardian_work" is mis-handled by Git for Windows, which then reports
        # an empty destination as "already exists and is not an empty directory".
        self.base_workdir = Path(base_workdir or config.workdir).expanduser().resolve()
        self.base_workdir.mkdir(parents=True, exist_ok=True)

    def remove_workspace(self, repo: RepositoryInfo) -> bool:
        """Deletes the clone/extraction Guardian created for a repository.

        Only GITHUB and ZIP repositories own a workspace. LOCAL repositories point
        at the user's own directory and are never touched. As a second guard, the
        path must be a direct child of base_workdir. Returns True if a directory
        was removed.
        """
        if repo.source_type not in (RepositoryType.GITHUB, RepositoryType.ZIP):
            return False
        target = Path(repo.local_path).resolve()
        if target.parent != self.base_workdir or not target.is_dir():
            return False

        def _clear_readonly(func, path, _exc):
            # Git marks pack files read-only, which blocks deletion on Windows.
            os.chmod(path, stat.S_IWRITE)
            func(path)

        if sys.version_info >= (3, 12):
            shutil.rmtree(target, onexc=_clear_readonly)
        else:
            shutil.rmtree(target, onerror=_clear_readonly)
        return True

    def ingest_local(self, local_path: str, base_sha: Optional[str] = None) -> RepositoryInfo:
        """Ingests a local Git repository safely without executing any repository code."""
        resolved = Path(local_path).resolve()
        if not resolved.exists():
            raise IngestionError(f"Local path does not exist: {local_path}")
        if not (resolved / ".git").exists():
            # If not a git repo, initialize temporary git repo safely
            self._ensure_safe_git_repo(resolved)

        head_sha, resolved_base = self._resolve_shas(resolved, base_sha)
        repo_name = resolved.name
        repo_id = f"local-{uuid.uuid4().hex[:8]}"

        return RepositoryInfo(
            repo_id=repo_id,
            name=repo_name,
            source_type=RepositoryType.LOCAL,
            source_uri=str(resolved),
            local_path=str(resolved),
            base_commit_sha=resolved_base,
            head_commit_sha=head_sha,
            branch=self._get_current_branch(resolved),
        )

    def ingest_github(
        self, github_url: str, base_sha: Optional[str] = None, branch: Optional[str] = None
    ) -> RepositoryInfo:
        """Clones a GitHub repository safely into an isolated workspace."""
        clean_url = github_url.strip().rstrip("/")
        if not self._is_valid_github_url(clean_url):
            raise IngestionError(f"Invalid or untrusted GitHub URL: {github_url}")

        repo_id = f"gh-{uuid.uuid4().hex[:8]}"
        target_dir = self.base_workdir / repo_id
        # Let git create the destination itself; pre-creating it makes the clone
        # depend on git's "existing but empty" check.
        if target_dir.exists():
            raise IngestionError(f"Clone destination already exists: {target_dir}")

        cmd = ["git", "clone", "--depth", "50"]
        if branch:
            cmd.extend(["--branch", branch])
        cmd.extend([clean_url, str(target_dir)])

        # Run git clone safely without credentials leaking or code execution
        try:
            subprocess.run(
                cmd,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            shutil.rmtree(target_dir, ignore_errors=True)
            raise IngestionError(f"Git clone timed out for {github_url}")
        except subprocess.CalledProcessError as e:
            shutil.rmtree(target_dir, ignore_errors=True)
            raise IngestionError(f"Git clone failed: {e.stderr.decode('utf-8', errors='ignore')}")

        head_sha, resolved_base = self._resolve_shas(target_dir, base_sha)
        repo_name = clean_url.rstrip("/").split("/")[-1].replace(".git", "")

        return RepositoryInfo(
            repo_id=repo_id,
            name=repo_name,
            source_type=RepositoryType.GITHUB,
            source_uri=github_url,
            local_path=str(target_dir),
            base_commit_sha=resolved_base,
            head_commit_sha=head_sha,
            branch=branch or self._get_current_branch(target_dir),
        )

    def ingest_zip(self, zip_path: str, base_sha: Optional[str] = None) -> RepositoryInfo:
        """Ingests a ZIP archive, strictly preventing Zip Slip and directory traversal."""
        zip_file = Path(zip_path).resolve()
        if not zip_file.exists():
            raise IngestionError(f"ZIP file does not exist: {zip_path}")

        repo_id = f"zip-{uuid.uuid4().hex[:8]}"
        target_dir = self.base_workdir / repo_id
        target_dir.mkdir(parents=True, exist_ok=True)

        try:
            with zipfile.ZipFile(zip_file, "r") as z:
                # Security check: detect path traversal (Zip Slip)
                for member in z.infolist():
                    target_path = (target_dir / member.filename).resolve()
                    if not str(target_path).startswith(str(target_dir.resolve())):
                        raise IngestionError(f"Path traversal detected in ZIP: {member.filename}")
                z.extractall(target_dir)
        except Exception as e:
            shutil.rmtree(target_dir, ignore_errors=True)
            raise IngestionError(f"Failed to safely extract ZIP: {str(e)}")

        self._ensure_safe_git_repo(target_dir)
        head_sha, resolved_base = self._resolve_shas(target_dir, base_sha)

        return RepositoryInfo(
            repo_id=repo_id,
            name=zip_file.stem,
            source_type=RepositoryType.ZIP,
            source_uri=str(zip_file),
            local_path=str(target_dir),
            base_commit_sha=resolved_base,
            head_commit_sha=head_sha,
            branch="main",
        )

    def _resolve_shas(self, repo_dir: Path, base_sha: Optional[str]) -> Tuple[str, str]:
        """Resolves HEAD commit SHA and base commit SHA."""
        try:
            head_sha = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True, timeout=10
            ).strip()
        except Exception:
            head_sha = "0000000000000000000000000000000000000000"

        if base_sha:
            resolved_base = base_sha
        else:
            try:
                # Try to get previous commit SHA if exists
                resolved_base = subprocess.check_output(
                    ["git", "rev-parse", "HEAD~1"],
                    cwd=repo_dir,
                    text=True,
                    timeout=10,
                    stderr=subprocess.DEVNULL,
                ).strip()
            except Exception:
                resolved_base = head_sha

        return head_sha, resolved_base

    def _get_current_branch(self, repo_dir: Path) -> str:
        try:
            branch = subprocess.check_output(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=repo_dir,
                text=True,
                timeout=10,
            ).strip()
            return branch if branch != "HEAD" else "main"
        except Exception:
            return "main"

    def _ensure_safe_git_repo(self, repo_dir: Path):
        """Initializes a clean git repository if missing, strictly local."""
        if not (repo_dir / ".git").exists():
            subprocess.run(
                ["git", "init"], cwd=repo_dir, check=True, capture_output=True, timeout=10
            )
            subprocess.run(
                ["git", "config", "user.name", "Guardian Scanner"],
                cwd=repo_dir,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "config", "user.email", "guardian@internal.local"],
                cwd=repo_dir,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "add", "."], cwd=repo_dir, check=True, capture_output=True, timeout=20
            )
            subprocess.run(
                ["git", "commit", "-m", "Initial commit for scanning", "--allow-empty"],
                cwd=repo_dir,
                check=True,
                capture_output=True,
                timeout=20,
            )

    def _is_valid_github_url(self, url: str) -> bool:
        """Validates GitHub URL format."""
        clean = url.strip().rstrip("/")
        pattern = r"^(https?:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?(\.git)?)$"
        return bool(re.match(pattern, clean))
