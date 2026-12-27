"""check_setup and compare_runs."""

from datetime import datetime, timedelta, timezone

import pytest

import run_history
import setup_check
import server

T0 = datetime(2026, 10, 1, tzinfo=timezone.utc)


def finding(fid, title="x"):
    return {"id": fid, "title": title, "severity": "high", "issue_type": "injection", "file": "app.py",
            "evidence": "secret-ish value that must not be stored"}


# ---------------------------------------------------------------- check_setup

def test_check_setup_reports_every_tool():
    result = setup_check.check()
    assert [t["name"] for t in result["tools"]] == ["uv", "gitleaks", "semgrep", "osv-scanner", "trivy", "gh", "aws", "gcloud"]
    for t in result["tools"]:
        assert t["installed"] == ("version" in t) and t["installed"] != ("install" in t)
    assert result["ready"]["readiness_and_documents"] is True


def test_missing_tool_gets_install_command(monkeypatch):
    monkeypatch.setattr(setup_check, "find", lambda tool: None if tool == "trivy" else "/bin/echo")
    monkeypatch.setattr(setup_check, "gh_auth", lambda gh: {"logged_in": True, "user": "u", "scopes": ["repo", "read:org"]})
    result = setup_check.check()
    trivy = next(t for t in result["tools"] if t["name"] == "trivy")
    assert not trivy["installed"] and "trivy" in trivy["install"]
    assert result["ready"]["security_scan"] is False and result["ready"]["github_evidence"] is True
    assert any(s.startswith("trivy:") for s in result["next_steps"])


def test_missing_gh_scope_blocks_github_evidence(monkeypatch):
    monkeypatch.setattr(setup_check, "find", lambda tool: "/bin/echo")
    monkeypatch.setattr(setup_check, "gh_auth", lambda gh: {"logged_in": True, "user": "u", "scopes": ["repo"],
                                                            "missing_scopes": ["read:org"],
                                                            "fix": "gh auth refresh -h github.com -s read:org"})
    result = setup_check.check()
    assert result["ready"]["github_evidence"] is False
    assert any("read:org" in s for s in result["next_steps"])


@pytest.mark.parametrize("os_, brew, expected", [
    ("macos", False, "brew install gh"),
    ("linux", True, "brew install gh"),
    ("linux", False, "install_linux.md"),
    ("windows", False, "WSL"),
])
def test_install_commands_per_os(os_, brew, expected):
    assert expected in setup_check.install_command("gh", os_, brew)


def test_aws_cli_installs_as_awscli():
    assert setup_check.install_command("aws", "macos", True) == "brew install awscli"


def test_aws_without_login_is_not_ready(monkeypatch):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    result = setup_check.aws_profiles("/usr/bin/true")      # prints no profiles
    assert result["profiles"] == [] and result["fix"].startswith("aws configure")


def test_aws_profiles_are_listed(monkeypatch, tmp_path):
    fake = tmp_path / "aws"
    fake.write_text("#!/bin/sh\nprintf 'default\\nprod\\n'\n")
    fake.chmod(0o755)
    result = setup_check.aws_profiles(str(fake))
    assert result["profiles"] == ["default", "prod"] and "problem" not in result


def test_gcloud_install_commands():
    assert setup_check.install_command("gcloud", "macos", True) == "brew install --cask google-cloud-sdk"
    assert "cloud.google.com/sdk" in setup_check.install_command("gcloud", "linux", True)   # no casks on Linux


def test_gcloud_login_and_default_project(tmp_path):
    fake = tmp_path / "gcloud"
    fake.write_text('#!/bin/sh\nif [ "$1" = auth ]; then echo someone@acme.io; else echo acme-prod; fi\n')
    fake.chmod(0o755)
    result = setup_check.gcp_login(str(fake))
    assert result == {"logged_in": True, "default_project": "acme-prod"}        # no account names returned


def test_gcloud_without_login_is_not_ready():
    result = setup_check.gcp_login("/usr/bin/true")
    assert result["logged_in"] is False and result["fix"] == "gcloud auth login"


# ---------------------------------------------------------------- compare_runs

def test_first_run_has_nothing_to_compare(tmp_path):
    assert run_history.compare(tmp_path)["runs"] == 0
    run_history.save_snapshot(tmp_path, "security-findings", [finding("A")], now=T0)
    result = run_history.compare(tmp_path)
    assert result["first_run"] is True and result["open"] == 1


def test_two_runs_with_a_fix_in_between(tmp_path):
    run_history.save_snapshot(tmp_path, "security-findings", [finding("A"), finding("B")], now=T0)
    run_history.save_snapshot(tmp_path, "security-findings", [finding("B")], now=T0 + timedelta(days=7))
    result = run_history.compare(tmp_path, now=T0 + timedelta(days=7))
    assert [f["id"] for f in result["fixed"]] == ["A"]
    assert result["new"] == []
    assert result["summary"] == "0 new, 1 fixed, 1 still open"


def test_open_age_counts_from_first_appearance(tmp_path):
    for days, ids in [(0, ["A"]), (20, ["A", "C"]), (40, ["A", "C", "D"])]:
        run_history.save_snapshot(tmp_path, "security-findings", [finding(i) for i in ids], now=T0 + timedelta(days=days))
    result = run_history.compare(tmp_path, now=T0 + timedelta(days=40))
    ages = {f["id"]: f["open_days"] for f in result["still_open"]}
    assert ages == {"A": 40, "C": 20}
    assert [f["id"] for f in result["new"]] == ["D"]
    assert result["summary"].endswith("(1 open for more than 30 days)")


def test_kinds_are_compared_separately_and_evidence_is_not_stored(tmp_path):
    run_history.save_snapshot(tmp_path, "security-findings", [finding("A")], now=T0)
    run_history.save_snapshot(tmp_path, "readiness-gaps", [finding("G")], now=T0 + timedelta(days=1))
    assert run_history.compare(tmp_path, "security-findings")["first_run"] is True
    text = "".join(p.read_text() for p in (tmp_path / "history").iterdir())
    assert "secret-ish" not in text


def test_export_findings_saves_a_snapshot_and_reports_the_change(tmp_path):
    gap = {"title": "MFA not enforced", "severity": "high", "issue_type": "readiness-gap", "file": "organization",
           "line": None, "source": "questionnaire E2", "evidence": "E2", "why": "x", "fix": "y",
           "soc2": ["CC6.1"], "iso27001": ["A.8.5"]}
    out = str(tmp_path / "results")
    first = server.export_findings(str(tmp_path), [gap], output_dir=out, kind="readiness-gaps")
    assert first["since_last_run"].startswith("First saved run")
    second = server.export_findings(str(tmp_path), [], output_dir=out, kind="readiness-gaps")
    assert second["since_last_run"] == "0 new, 1 fixed, 0 still open"
    assert server.compare_runs(out, "readiness-gaps")["fixed"][0]["title"] == "MFA not enforced"


def test_control_failures_export_kind(tmp_path):
    f = {"id": "AEK-0000000001", "title": "G11: Dependabot", "severity": "high", "issue_type": "control-failure",
         "file": "github:acme/app", "line": None, "source": "github evidence G11", "evidence": "disabled",
         "why": "x", "fix": "y", "soc2": ["CC7.1"], "iso27001": ["A.8.8"]}
    result = server.export_findings(str(tmp_path), [f], ticketing="jira", output_dir=str(tmp_path / "r"),
                                    kind="control-failures")
    assert any(p.endswith("control-failures.csv") for p in result["files"])
    assert any(p.endswith("control-failures-jira.csv") for p in result["files"])
