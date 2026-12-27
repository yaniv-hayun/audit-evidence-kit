"""The MCP server as Claude sees it: tool list, schemas, and error handling,
over the real stdio protocol."""

import asyncio
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = Path(__file__).resolve().parents[1] / "server.py"
EXPECTED_TOOLS = {"scan_secrets", "scan_git_history", "scan_code", "scan_dependencies", "scan_infrastructure",
                  "run_all_scans", "export_findings", "detect_branding", "save_branding",
                  "generate_document", "list_endpoints", "check_setup", "collect_github_evidence",
                  "compare_runs", "capture_github_screenshots", "plan_github_screenshots",
                  "add_github_screenshots", "build_evidence_index", "collect_aws_evidence", "collect_gcp_evidence",
                  "plan_cloud_screenshots", "add_cloud_screenshots"}
GAP = {"title": "MFA not enforced", "severity": "high", "issue_type": "readiness-gap", "file": "organization",
       "line": None, "source": "questionnaire E2", "evidence": "E2 = encouraged only", "why": "x", "fix": "y",
       "soc2": ["CC6.1"], "iso27001": ["A.8.5"]}


def call(coro_fn):
    async def run():
        params = StdioServerParameters(command=sys.executable, args=[str(SERVER)])
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                return await coro_fn(s)
    return asyncio.run(run())


def test_all_tools_are_exposed_with_descriptions():
    tools = call(lambda s: s.list_tools()).tools
    assert {t.name for t in tools} == EXPECTED_TOOLS
    assert all(t.description and len(t.description) > 40 for t in tools)


def test_export_defaults_to_audit_results_and_ids_are_stable(tmp_path):
    async def go(s):
        a = await s.call_tool("export_findings", {"path": str(tmp_path), "findings": [GAP], "kind": "readiness-gaps"})
        b = await s.call_tool("export_findings", {"path": str(tmp_path), "findings": [GAP], "kind": "readiness-gaps"})
        return a.structured_content, b.structured_content
    a, b = call(go)
    assert a["output_dir"] == str((tmp_path / "audit-results").resolve())
    assert a["ids"] == b["ids"]


@pytest.mark.parametrize("args", [
    {"ticketing": "trello"},                         # not a supported system
    {"kind": "../../etc/passwd"},                    # path traversal via kind
    {"output_dir": "/System/not-allowed-here"},      # can't create
])
def test_bad_export_arguments_return_clean_errors(tmp_path, args):
    async def go(s):
        return await s.call_tool("export_findings", {"path": str(tmp_path), "findings": [GAP], **args})
    assert call(go).is_error


def test_branding_ssrf_attempt_returns_a_clean_error(tmp_path):
    async def go(s):
        return await s.call_tool("detect_branding", {"url": "http://169.254.169.254", "results_dir": str(tmp_path)})
    result = call(go)
    assert result.is_error and "non-public" in result.content[0].text


# ---------------------------------------------------------------- 2.0.1: '/Dev/x' typed for '~/Dev/x'

def test_missing_folder_suggests_the_home_folder(tmp_path, monkeypatch):
    import scanners
    from mcp.server.mcpserver.exceptions import ToolError
    import server
    (tmp_path / "Dev" / "Leanback").mkdir(parents=True)
    (tmp_path / "Desktop").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(ToolError, match=f"Did you mean {tmp_path}/Dev/Leanback"):
        server.require_folder("/Dev/Leanback")
    with pytest.raises(ToolError, match=f"Did you mean {tmp_path}/Desktop/Leanback Git"):
        server.require_absolute("/Desktop/Leanback Git")
    with pytest.raises(ValueError, match="Not a folder"):   # no hint when home has no such folder either
        scanners.resolve_root("/Nowhere-xyz/project")
    assert scanners.home_hint("/Nowhere-xyz/project") == ""
    assert server.require_absolute(str(tmp_path / "new-results")) == str(tmp_path / "new-results")   # may not exist yet
    assert server.require_folder(str(tmp_path / "Dev" / "Leanback")) == str((tmp_path / "Dev" / "Leanback").resolve())


def test_missing_folder_is_not_reported_as_gh_missing():
    import github_evidence
    with pytest.raises(github_evidence.GitHubError, match="Not a folder"):
        github_evidence.detect_repo("/Nowhere-xyz/project")
