"""Tests for repository ingestion, commit resolution, and path traversal defenses."""

import os
import stat
import zipfile
import pytest
from pathlib import Path
from guardian.core.errors import IngestionError
from guardian.core.models import RepositoryInfo, RepositoryType
from guardian.ingestion.repository import RepositoryIngestion


def test_ingest_local_repository(temp_repo):
    ingestor = RepositoryIngestion()
    repo_info = ingestor.ingest_local(str(temp_repo))

    assert repo_info.source_type == RepositoryType.LOCAL
    assert Path(repo_info.local_path).resolve() == temp_repo.resolve()
    assert len(repo_info.head_commit_sha) == 40
    assert repo_info.name.startswith("guardian_test_repo_")


def test_ingest_zip_repository(temp_repo, tmp_path):
    zip_path = tmp_path / "test_repo.zip"
    with zipfile.ZipFile(zip_path, "w") as z:
        for f in temp_repo.rglob("*"):
            if f.is_file():
                z.write(f, arcname=f.relative_to(temp_repo))

    ingestor = RepositoryIngestion(base_workdir=str(tmp_path / "work"))
    repo_info = ingestor.ingest_zip(str(zip_path))

    assert repo_info.source_type == RepositoryType.ZIP
    assert Path(repo_info.local_path).exists()
    assert (Path(repo_info.local_path) / "requirements.txt").exists()


def test_zip_slip_prevention(tmp_path):
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as z:
        z.writestr("../../../evil.txt", "malicious payload")

    ingestor = RepositoryIngestion(base_workdir=str(tmp_path / "work"))
    with pytest.raises(IngestionError, match="Path traversal detected"):
        ingestor.ingest_zip(str(evil_zip))


def test_invalid_github_url():
    ingestor = RepositoryIngestion()
    with pytest.raises(IngestionError, match="Invalid or untrusted GitHub URL"):
        ingestor.ingest_github("https://malicious.site/repo.git;rm -rf /")


def _repo_info(source_type, local_path):
    return RepositoryInfo(
        repo_id="r-1", name="r", source_type=source_type, source_uri=str(local_path),
        local_path=str(local_path), base_commit_sha="a" * 40, head_commit_sha="a" * 40,
    )


def test_remove_workspace_deletes_clone_inside_workdir(tmp_path):
    ingestor = RepositoryIngestion(base_workdir=str(tmp_path / "work"))
    clone = ingestor.base_workdir / "gh-1234abcd"
    (clone / ".git" / "objects").mkdir(parents=True)
    packed = clone / ".git" / "objects" / "pack.idx"
    packed.write_text("x")
    os.chmod(packed, stat.S_IREAD)  # git leaves pack files read-only

    assert ingestor.remove_workspace(_repo_info(RepositoryType.GITHUB, clone)) is True
    assert not clone.exists()


def test_remove_workspace_never_touches_local_or_outside_paths(tmp_path):
    ingestor = RepositoryIngestion(base_workdir=str(tmp_path / "work"))
    user_dir = tmp_path / "my_project"
    user_dir.mkdir()

    assert ingestor.remove_workspace(_repo_info(RepositoryType.LOCAL, user_dir)) is False
    # Even a GITHUB/ZIP record pointing outside the workdir is refused.
    assert ingestor.remove_workspace(_repo_info(RepositoryType.ZIP, user_dir)) is False
    assert ingestor.remove_workspace(_repo_info(RepositoryType.GITHUB, ingestor.base_workdir)) is False
    assert user_dir.exists() and ingestor.base_workdir.exists()
