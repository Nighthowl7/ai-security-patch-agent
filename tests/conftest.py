"""Pytest test fixtures for Guardian."""

import atexit
import os
import shutil
import tempfile
from pathlib import Path
import pytest

# Point Guardian at a throwaway database before any guardian module is imported.
# guardian.api.app opens config.db_path at import time, so without this the API
# tests write their repositories and scans into the developer's real guardian.db.
_TEST_DB_DIR = tempfile.mkdtemp(prefix="guardian_test_db_")
os.environ["GUARDIAN_DB_PATH"] = os.path.join(_TEST_DB_DIR, "guardian_test.db")
atexit.register(shutil.rmtree, _TEST_DB_DIR, ignore_errors=True)

# Normal test runs must not spend AI credit or depend on the network, so they use
# Guardian's real "no API key" and "offline threat intel" modes. Setting the keys
# to empty here (before guardian.core.config loads .env) stops .env from adding
# them. Run with GUARDIAN_LIVE_TESTS=1 to also run the tests marked @pytest.mark.live,
# which call the real AI provider and download CISA KEV / FIRST EPSS data.
LIVE = os.getenv("GUARDIAN_LIVE_TESTS") == "1"
if not LIVE:
    for _key in ("GEMINI_API_KEY", "DEEPSEEK_API_KEY"):
        os.environ[_key] = ""
    os.environ["GUARDIAN_THREAT_INTEL"] = "offline"


def pytest_configure(config):
    config.addinivalue_line("markers", "live: calls real AI / threat-intel services (needs GUARDIAN_LIVE_TESTS=1)")


def pytest_collection_modifyitems(config, items):
    if LIVE:
        return
    skip = pytest.mark.skip(reason="live test: set GUARDIAN_LIVE_TESTS=1 (uses real API keys and network)")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def temp_repo():
    """Creates a temporary clean git repository with dummy vulnerable dependencies and files."""
    temp_dir = tempfile.mkdtemp(prefix="guardian_test_repo_")
    repo_path = Path(temp_dir)

    # Write requirements.txt with known vulnerable packages
    req_file = repo_path / "requirements.txt"
    req_file.write_text("requests==2.19.0\npyyaml==5.1\npytest>=7.0.0\n", encoding="utf-8")

    # Write a python file importing the package
    src_file = repo_path / "app.py"
    src_file.write_text("import requests\nimport yaml\n\ndef run():\n    return 'ok'\n", encoding="utf-8")

    # Write a test file
    test_file = repo_path / "test_app.py"
    test_file.write_text("from app import run\n\ndef test_run():\n    assert run() == 'ok'\n", encoding="utf-8")

    # Write a GitHub Actions workflow with an unpinned action
    wf_dir = repo_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    wf_file = wf_dir / "ci.yml"
    wf_file.write_text(
        "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@main\n      - run: echo 'CI'\n",
        encoding="utf-8",
    )

    yield repo_path

    shutil.rmtree(temp_dir, ignore_errors=True)
