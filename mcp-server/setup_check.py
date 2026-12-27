"""Check that every outside tool the plugin uses is installed, before a scan
starts, instead of failing half-way through.

Reports each tool's version (or that it's missing) with the install command
for this OS, and whether `gh` is logged in with the scopes the GitHub evidence
collector needs. No MCP code here.
"""

import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

# name, version args, what it's needed for
TOOLS = [
    ("uv", ["--version"], "running the plugin's MCP server"),
    ("gitleaks", ["version"], "security scan: secrets in files and git history"),
    ("semgrep", ["--version"], "security scan: code vulnerabilities"),
    ("osv-scanner", ["--version"], "security scan: vulnerable dependencies and licenses"),
    ("trivy", ["--version"], "security scan: Dockerfile / Terraform / Kubernetes"),
    ("gh", ["--version"], "GitHub evidence"),
    ("aws", ["--version"], "AWS evidence"),
    ("gcloud", ["--version"], "Google Cloud evidence"),
]
SECURITY_SCAN = ("gitleaks", "semgrep", "osv-scanner", "trivy")
REQUIRED_SCOPES = ("repo", "read:org")

LINUX_INSTALL = {
    "uv": "curl -LsSf https://astral.sh/uv/install.sh | sh",
    "semgrep": "pipx install semgrep",
    "gitleaks": "download from https://github.com/gitleaks/gitleaks/releases and put it on your PATH",
    "osv-scanner": "download from https://github.com/google/osv-scanner/releases and put it on your PATH",
    "trivy": "see https://trivy.dev/latest/getting-started/installation/",
    "gh": "see https://github.com/cli/cli/blob/trunk/docs/install_linux.md",
    "aws": "see https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html",
    "gcloud": "see https://cloud.google.com/sdk/docs/install",
}
BREW_NAMES = {"aws": "awscli", "gcloud": "--cask google-cloud-sdk"}


def os_name() -> str:
    system = platform.system()
    if system == "Linux" and "microsoft" in platform.release().lower():
        return "wsl"
    return {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(system, system.lower())


def install_command(tool: str, os_: str, has_brew: bool) -> str:
    if tool == "gcloud" and os_ != "macos":   # the Homebrew cask is macOS-only
        return "use WSL 2, then follow the Linux steps" if os_ == "windows" else LINUX_INSTALL[tool]
    if os_ == "macos" or has_brew:
        return f"brew install {BREW_NAMES.get(tool, tool)}"
    if os_ == "windows":
        return "use WSL 2 (https://learn.microsoft.com/windows/wsl/install), then follow the Linux steps"
    return LINUX_INSTALL[tool]


def find(tool: str) -> str | None:
    """Same lookup as scanners.find_binary: next to this Python first, then PATH."""
    venv_bin = Path(sys.executable).parent / tool
    return str(venv_bin) if venv_bin.exists() else shutil.which(tool)


def version_of(binary: str, args: list[str]) -> str:
    try:
        out = subprocess.run([binary, *args], capture_output=True, text=True, timeout=30)
        text = (out.stdout or out.stderr).strip()
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    m = re.search(r"\d+\.\d+(\.\d+)?", text)
    return m.group(0) if m else (text.splitlines()[0][:40] if text else "unknown")


def gh_auth(gh: str | None) -> dict:
    """Who gh is logged in as, and the token's scopes (from the API's own
    X-OAuth-Scopes header, which covers the active account only)."""
    if not gh:
        return {"logged_in": False, "problem": "gh is not installed"}
    try:
        out = subprocess.run([gh, "api", "--include", "user"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"logged_in": False, "problem": f"gh api failed: {exc}"}
    status = re.match(r"HTTP/[\d.]+ (\d{3})", out.stdout)
    if not status or status.group(1) != "200":
        return {"logged_in": False, "problem": "not logged in or token expired", "fix": "gh auth login"}
    login = re.search(r'"login"\s*:\s*"([^"]+)"', out.stdout)
    header = re.search(r"^X-Oauth-Scopes:\s*(.*)$", out.stdout, re.IGNORECASE | re.MULTILINE)
    result = {"logged_in": True, "user": login.group(1) if login else "unknown"}
    if header is None:
        result["scopes"] = "unknown (fine-grained token: it needs read access to administration, contents, "\
                           "pull requests, metadata, Dependabot alerts and code scanning alerts)"
        return result
    scopes = [s.strip() for s in header.group(1).split(",") if s.strip()]
    missing = [s for s in REQUIRED_SCOPES if s not in scopes]
    result["scopes"] = scopes
    if missing:
        result["missing_scopes"] = missing
        result["fix"] = f"gh auth refresh -h github.com -s {','.join(missing)}"
    return result


def aws_profiles(aws: str | None) -> dict:
    """Profile names only (no keys, no network call): the AWS evidence step asks
    the user which one to use. Credentials in environment variables count too."""
    import os
    if not aws:
        return {"profiles": [], "problem": "AWS CLI is not installed"}
    try:
        out = subprocess.run([aws, "configure", "list-profiles"], capture_output=True, text=True, timeout=30)
        profiles = [p.strip() for p in out.stdout.splitlines() if p.strip()]
    except (OSError, subprocess.TimeoutExpired):
        profiles = []
    result = {"profiles": profiles, "env_credentials": bool(os.environ.get("AWS_ACCESS_KEY_ID"))}
    if not profiles and not result["env_credentials"]:
        result["problem"] = "no AWS login set up"
        result["fix"] = "aws configure (or aws configure sso)"
    return result


def gcp_login(gcloud: str | None) -> dict:
    """Whether gcloud has an active account, and its default project. Local only
    (no network call), and no account names: the GCP evidence step asks the
    user which project to use."""
    if not gcloud:
        return {"logged_in": False, "problem": "gcloud is not installed"}
    try:
        accounts = subprocess.run([gcloud, "auth", "list", "--filter=status:ACTIVE", "--format=value(account)"],
                                  capture_output=True, text=True, timeout=30).stdout.strip()
        project = subprocess.run([gcloud, "config", "get-value", "project", "--quiet"],
                                 capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        accounts, project = "", ""
    result = {"logged_in": bool(accounts),
              "default_project": project if project and project != "(unset)" else None}
    if not accounts:
        result["problem"] = "gcloud is not signed in"
        result["fix"] = "gcloud auth login"
    return result


def screenshots_ready() -> dict:
    import screenshots   # imported here: it pulls in Pillow, which check() otherwise doesn't need
    entry = {"name": "chromium (Playwright)", "installed": screenshots.browser_installed(),
             "needed_for": "GitHub evidence screenshots (optional; Playwright itself is fetched by uv when used)"}
    if not entry["installed"]:
        entry["install"] = screenshots.INSTALL_BROWSER
    return entry


def check() -> dict:
    os_ = os_name()
    has_brew = shutil.which("brew") is not None
    tools = []
    for name, args, needed_for in TOOLS:
        binary = find(name)
        entry = {"name": name, "installed": bool(binary), "needed_for": needed_for}
        if binary:
            entry["version"] = version_of(binary, args)
        else:
            entry["install"] = install_command(name, os_, has_brew)
        tools.append(entry)
    installed = {t["name"] for t in tools if t["installed"]}
    auth = gh_auth(find("gh"))
    aws = aws_profiles(find("aws"))
    gcp = gcp_login(find("gcloud"))
    ready_scan = all(t in installed for t in SECURITY_SCAN)
    ready_gh = "gh" in installed and auth.get("logged_in", False) and not auth.get("missing_scopes")
    missing = [t for t in tools if not t["installed"]]
    next_steps = [f"{t['name']}: {t['install']}" for t in missing]
    if "gh" in installed and auth.get("fix"):
        next_steps.append(f"gh login: {auth['fix']}")
    if "aws" in installed and aws.get("fix"):
        next_steps.append(f"AWS login: {aws['fix']}")
    if "gcloud" in installed and gcp.get("fix"):
        next_steps.append(f"Google Cloud login: {gcp['fix']}")
    shots = screenshots_ready()
    if not shots["installed"]:
        next_steps.append(f"(optional) screenshots browser: {shots['install']}")
    return {
        "os": os_,
        "homebrew": has_brew,
        "tools": tools,
        "gh_auth": auth,
        "aws": aws,
        "gcp": gcp,
        "optional": [shots],
        "ready": {
            "security_scan": ready_scan,
            "github_evidence": ready_gh,
            "aws_evidence": "aws" in installed and not aws.get("problem"),
            "gcp_evidence": "gcloud" in installed and gcp.get("logged_in", False),
            "readiness_and_documents": True,   # pure Python: always available
            "github_screenshots": ready_gh and shots["installed"],
        },
        "next_steps": next_steps,
    }
