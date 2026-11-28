import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "examples" / "vulnerable-app"
FAKE_KEY = "sk_live_FAKE51HxyzABCDEF0123456789"

SCANNERS = ("gitleaks", "semgrep", "osv-scanner", "trivy")
missing = [s for s in SCANNERS if not shutil.which(s)]
needs_scanners = pytest.mark.skipif(bool(missing), reason=f"scanners not installed: {missing}")


@pytest.fixture(scope="session")
def full_scan():
    """One run_all_scans of the test app, shared by all tests (it's slow)."""
    import server
    return server.run_all_scans(str(APP))


@pytest.fixture
def git_repo(tmp_path):
    """An empty git repo with a local identity, for history tests."""
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "test")
    git("config", "commit.gpgsign", "false")
    return tmp_path, git
