"""GitHub evidence collector, with recorded-style API responses (no network),
plus one network test against this repository (run with -m network)."""

import copy
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import re

import github_evidence as g
from github_evidence import Api, Response

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
REPO = "acme/app"
HEAD = "h" * 40


def pr(number, author="alice", reviews=(), head=HEAD, merged="2026-11-20T10:00:00Z"):
    return {"number": number, "title": f"PR {number}", "url": f"https://github.com/{REPO}/pull/{number}",
            "mergedAt": merged, "headRefOid": head, "author": {"login": author}, "mergedBy": {"login": author},
            "reviews": {"nodes": [{"author": {"login": who}, "submittedAt": "2026-11-20T09:00:00Z",
                                   "commit": {"oid": oid}} for who, oid in reviews]}}


def commit(oid, pr_number=None):
    prs = [{"number": pr_number, "merged": True, "baseRefName": "main"}] if pr_number else []
    return {"oid": oid * 40 if len(oid) == 1 else oid, "committedDate": "2026-11-20T10:00:00Z",
            "messageHeadline": f"commit {oid}", "author": {"user": {"login": "alice"}},
            "associatedPullRequests": {"nodes": prs}}


def good_org() -> dict:
    """A well-configured organization repository: every check passes."""
    return {
        "user": Response(200, {"login": "auditor"}),
        f"repos/{REPO}": Response(200, {
            "default_branch": "main", "private": True, "owner": {"type": "Organization"},
            "security_and_analysis": {"secret_scanning": {"status": "enabled"},
                                      "secret_scanning_push_protection": {"status": "enabled"}}}),
        f"repos/{REPO}/rules/branches/main": Response(200, [
            {"type": "deletion", "ruleset_id": 7},
            {"type": "non_fast_forward", "ruleset_id": 7},
            {"type": "pull_request", "ruleset_id": 7, "parameters": {
                "required_approving_review_count": 1, "dismiss_stale_reviews_on_push": True,
                "require_last_push_approval": True}}]),
        f"repos/{REPO}/branches/main/protection": Response(404, {"message": "Branch not protected"}),
        f"repos/{REPO}/rulesets/7": Response(200, {"name": "main", "bypass_actors": [
            {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "pull_request"}]}),
        f"repos/{REPO}/codeowners/errors": Response(200, {"errors": []}),
        f"repos/{REPO}/collaborators?affiliation=all": Response(200, [
            {"login": "alice", "type": "User", "role_name": "admin", "permissions": {"admin": True, "push": True}},
            {"login": "bob", "type": "User", "role_name": "write", "permissions": {"admin": False, "push": True}},
            {"login": "dependabot", "type": "Bot", "permissions": {"push": True}}]),
        f"repos/{REPO}/collaborators?affiliation=outside": Response(200, []),
        "orgs/acme": Response(200, {"two_factor_requirement_enabled": True}),
        f"repos/{REPO}/keys": Response(200, []),
        f"repos/{REPO}/vulnerability-alerts": Response(204, None),
        f"repos/{REPO}/dependabot/alerts?state=open&severity=critical,high": Response(200, []),
        f"repos/{REPO}/code-scanning/alerts?state=open": Response(200, []),
        f"repos/{REPO}/actions/permissions": Response(200, {"enabled": True, "allowed_actions": "selected"}),
        f"repos/{REPO}/actions/permissions/workflow": Response(200, {"default_workflow_permissions": "read"}),
        f"repos/{REPO}/rulesets/rule-suites?time_period=month&ref=refs/heads/main&rule_suite_result=bypass":
            Response(200, []),
        "graphql:prs": [pr(1, reviews=[("bob", HEAD)]), pr(2, author="bob", reviews=[("alice", HEAD)])],
        "graphql:commits": [commit("a", 1), commit("b", 2)],
    }


class FakeApi(Api):
    def __init__(self, routes: dict):
        super().__init__()
        self.routes = routes
        self.requested: list[str] = []

    def _run(self, args, stdin=None):
        if args[0] == "graphql":
            q = json.loads(stdin)["query"]
            key = "graphql:prs" if "search(" in q else "graphql:commits"
            self.requested.append(key)
            nodes = self.routes[key]
            if key == "graphql:prs":
                body = {"data": {"search": {"issueCount": len(nodes), "nodes": nodes,
                                            "pageInfo": {"hasNextPage": False, "endCursor": None}}}}
            else:
                body = {"data": {"repository": {"ref": {"target": {"history": {
                    "totalCount": len(nodes), "nodes": nodes, "pageInfo": {"hasNextPage": False}}}}}}}
            return Response(200, body)
        path = args[0]
        for suffix in ("&per_page=100&page=1", "?per_page=100&page=1"):
            path = path.removesuffix(suffix)
        self.requested.append(path)
        if "page=" in path:  # page 2+: our lists are short
            return Response(200, [])
        return copy.deepcopy(self.routes.get(path, Response(404, {"message": "Not Found"})))


def run(routes, tmp_path, **kw):
    api = FakeApi(routes)
    result = g.collect(str(tmp_path), str(tmp_path / "out"), repo=REPO, api=api, now=NOW, **kw)
    return result, api


def status(result) -> dict:
    return {c["id"]: c["status"] for c in result["checks"]}


# ---------------------------------------------------------------- happy path

def test_well_configured_org_repo_passes_everything(tmp_path):
    result, _ = run(good_org(), tmp_path)
    s = status(result)
    assert s.pop("G9") == "info"
    assert set(s.values()) == {"pass"}, s
    assert result["findings"] == []
    assert result["solo_maintainer"] is False


def test_only_read_requests_are_made(tmp_path):
    _, api = run(good_org(), tmp_path)
    assert {c["method"] for c in api.calls} <= {"GET", "POST"}
    assert all(c["url"].endswith("/graphql") for c in api.calls if c["method"] == "POST")


def test_secret_scanning_alerts_are_never_downloaded(tmp_path):
    # The alert list returns secrets in plain text; only the settings are read.
    _, api = run(good_org(), tmp_path)
    assert not any("secret-scanning" in p for p in api.requested)


# ---------------------------------------------------------------- branch protection

def test_unprotected_branch_fails_g1_to_g4(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/rules/branches/main"] = Response(200, [])
    result, _ = run(routes, tmp_path)
    s = status(result)
    assert [s[c] for c in ("G1", "G2", "G3", "G4")] == ["fail"] * 4
    assert s["G17"] == "not_applicable"
    assert {f["title"].split(":")[0] for f in result["findings"]} >= {"G1", "G2", "G3", "G4"}


def test_classic_branch_protection_is_used_when_there_is_no_ruleset(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/rules/branches/main"] = Response(200, [])
    routes[f"repos/{REPO}/branches/main/protection"] = Response(200, {
        "required_pull_request_reviews": {"required_approving_review_count": 2, "dismiss_stale_reviews": True},
        "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False},
        "enforce_admins": {"enabled": False}})
    s = status(run(routes, tmp_path)[0])
    assert [s[c] for c in ("G1", "G2", "G3", "G4")] == ["pass"] * 4
    assert s["G17"] == "info"


def test_non_admin_on_bypass_list_fails_g17(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/rulesets/7"] = Response(200, {"name": "main", "bypass_actors": [
        {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"},
        {"actor_id": 99, "actor_type": "Integration", "bypass_mode": "always"}]})
    result, _ = run(routes, tmp_path)
    g17 = next(c for c in result["checks"] if c["id"] == "G17")
    assert g17["status"] == "fail" and "Integration 99" in g17["detail"]


# ---------------------------------------------------------------- G6 PR approvals

@pytest.mark.parametrize("reviews, expected", [
    ([("bob", HEAD)], "approved"),
    ([], "no approval"),
    ([("alice", HEAD)], "self-approved only"),
    ([("bob", "old" * 13 + "x")], "approved before last push"),
])
def test_pr_review_outcomes(reviews, expected):
    assert g.review_pr(pr(1, author="alice", reviews=reviews))["result"] == expected


def test_pr_merged_without_approval_fails_g6_and_is_in_the_sample_csv(tmp_path):
    routes = good_org()
    routes["graphql:prs"] = [pr(1, reviews=[("bob", HEAD)]), pr(2, reviews=[])]
    result, _ = run(routes, tmp_path)
    g6 = next(c for c in result["checks"] if c["id"] == "G6")
    assert g6["status"] == "fail" and "#2 (no approval)" in g6["detail"]
    rows = list(csv.DictReader(open(Path(result["files"]["pr_sample"]))))
    assert [(r["number"], r["result"]) for r in rows] == [("1", "approved"), ("2", "no approval")]


def test_sample_is_spread_over_the_whole_period():
    items = list(range(100))
    sample = g.even_sample(items, 5)
    assert sample[0] == 0 and sample[-1] == 99 and len(sample) == 5
    assert g.even_sample(items[:3], 25) == [0, 1, 2]


def test_no_merged_prs_is_not_applicable(tmp_path):
    routes = good_org()
    routes["graphql:prs"] = []
    assert status(run(routes, tmp_path)[0])["G6"] == "not_applicable"


# ---------------------------------------------------------------- G7 direct pushes

def test_direct_push_fails_g7(tmp_path):
    routes = good_org()
    routes["graphql:commits"] = [commit("a", 1), commit("c")]
    result, _ = run(routes, tmp_path)
    g7 = next(c for c in result["checks"] if c["id"] == "G7")
    assert g7["status"] == "fail" and "1 of 2" in g7["detail"] and "cccccc" in g7["detail"]


# ---------------------------------------------------------------- account types and plans

def test_personal_account_repo_marks_org_checks_not_applicable(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}"].body["owner"]["type"] = "User"
    result, api = run(routes, tmp_path)
    assert status(result)["G8"] == "not_applicable"
    assert "orgs/acme" not in api.requested
    assert not any("affiliation=outside" in p for p in api.requested)


def test_org_2fa_hidden_from_non_owners_is_not_available(tmp_path):
    routes = good_org()
    routes["orgs/acme"] = Response(200, {"login": "acme"})
    assert status(run(routes, tmp_path)[0])["G8"] == "not_available"


def test_free_plan_private_repo_reports_not_available_not_failure(tmp_path):
    routes = good_org()
    del routes[f"repos/{REPO}"].body["security_and_analysis"]
    routes[f"repos/{REPO}/code-scanning/alerts?state=open"] = Response(
        403, {"message": "Advanced Security must be enabled for this repository to use code scanning."})
    result, _ = run(routes, tmp_path)
    s = status(result)
    assert s["G12"] == "not_available" and s["G13"] == "not_available"
    assert not any(f["title"].startswith(("G12", "G13")) for f in result["findings"])


def test_code_scanning_never_set_up_is_not_configured(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/code-scanning/alerts?state=open"] = Response(404, {"message": "no analysis found"})
    result, _ = run(routes, tmp_path)
    assert status(result)["G13"] == "not_configured"
    assert any(f["title"].startswith("G13") and f["severity"] == "low" for f in result["findings"])


# ---------------------------------------------------------------- vulnerabilities, keys, actions

def test_dependabot_disabled_or_old_alerts_fail_g11(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/vulnerability-alerts"] = Response(404, {"message": "Vulnerability alerts are disabled."})
    assert status(run(routes, tmp_path)[0])["G11"] == "fail"

    routes = good_org()
    routes[f"repos/{REPO}/dependabot/alerts?state=open&severity=critical,high"] = Response(200, [
        {"number": 3, "created_at": "2026-10-01T00:00:00Z", "security_advisory": {"severity": "critical"},
         "dependency": {"package": {"name": "lodash"}}},
        {"number": 4, "created_at": "2026-12-05T00:00:00Z", "security_advisory": {"severity": "high"},
         "dependency": {"package": {"name": "axios"}}}])
    g11 = next(c for c in run(routes, tmp_path / "2")[0]["checks"] if c["id"] == "G11")
    assert g11["status"] == "fail" and "lodash" in g11["detail"] and "axios" not in g11["detail"]


def test_old_write_deploy_key_fails_g10(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/keys"] = Response(200, [
        {"title": "ci", "read_only": False, "created_at": "2024-01-01T00:00:00Z"},
        {"title": "mirror", "read_only": True, "created_at": "2020-01-01T00:00:00Z"}])
    g10 = next(c for c in run(routes, tmp_path)[0]["checks"] if c["id"] == "G10")
    assert g10["status"] == "fail" and "ci" in g10["detail"].split("All keys")[0]
    assert "mirror" not in g10["detail"].split("All keys")[0]


def test_write_actions_token_fails_g14(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/actions/permissions/workflow"] = Response(200, {"default_workflow_permissions": "write"})
    assert status(run(routes, tmp_path)[0])["G14"] == "fail"


def test_bypasses_need_review(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/rulesets/rule-suites?time_period=month&ref=refs/heads/main&rule_suite_result=bypass"] = \
        Response(200, [{"actor_name": "alice", "pushed_at": "2026-12-01T10:00:00Z", "result": "bypass",
                        "before_sha": "1" * 40, "after_sha": "2" * 40}])
    result, _ = run(routes, tmp_path)
    assert status(result)["G16"] == "warn"
    summary = Path(result["files"]["summary"]).read_text()
    assert "Reason (fill in)" in summary and "alice" in summary


# ---------------------------------------------------------------- solo maintainer

def test_solo_maintainer_is_detected_and_explained(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}"].body["owner"]["type"] = "User"
    routes[f"repos/{REPO}/collaborators?affiliation=all"] = Response(200, [
        {"login": "alice", "type": "User", "role_name": "admin", "permissions": {"admin": True, "push": True}}])
    routes["graphql:prs"] = [pr(n, reviews=[]) for n in range(1, 31)]
    routes["graphql:commits"] = [commit("a"), commit("b")]
    result, _ = run(routes, tmp_path)
    assert result["solo_maintainer"] is True
    g6 = [f for f in result["findings"] if f["title"].startswith("G6")]
    assert len(g6) == 1 and g6[0]["severity"] == "medium"   # one finding, not 30
    assert "Compensating controls" in g6[0]["fix"]
    assert "One maintainer" in Path(result["files"]["summary"]).read_text()


# ---------------------------------------------------------------- output files

def test_evidence_files_manifest_and_history(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/actions/permissions/workflow"] = Response(200, {"default_workflow_permissions": "write"})
    result, _ = run(routes, tmp_path)
    folder = Path(result["files"]["folder"])
    assert folder.name == "2026-12-09"
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["read_only"] is True and manifest["gh_user"] == "auditor"
    for f in manifest["files"]:
        assert hashlib.sha256((folder / f["path"]).read_bytes()).hexdigest() == f["sha256"]
    assert {"summary.md", "pr-sample.csv", "raw/G1-effective-rules.json"} <= {f["path"] for f in manifest["files"]}
    raw = json.loads((folder / "raw" / "G14-workflow-permissions.json").read_text())
    assert raw["status"] == 200 and raw["url"].startswith("https://api.github.com/")

    run(routes, tmp_path)  # second run, same day: separate folder, history grows
    rows = list(csv.DictReader(open(Path(result["files"]["history"]))))
    assert len(rows) == 2 * len(result["checks"])
    assert len({r["evidence_folder"] for r in rows}) == 2


def test_failed_check_ids_are_stable_across_runs(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}/actions/permissions/workflow"] = Response(200, {"default_workflow_permissions": "write"})
    a, _ = run(routes, tmp_path)
    b, _ = run(routes, tmp_path)
    assert [f["id"] for f in a["findings"]] == [f["id"] for f in b["findings"]]
    assert a["findings"][0]["issue_type"] == "control-failure"


def test_missing_repo_is_a_clean_error(tmp_path):
    routes = good_org()
    del routes[f"repos/{REPO}"]
    with pytest.raises(g.GitHubError, match="not found"):
        run(routes, tmp_path)


def test_parse_include_output():
    out = "HTTP/2.0 404 Not Found\nX-A: b\n\n{\"message\": \"no\"}"
    resp = g.parse_include_output(out)
    assert resp.status == 404 and resp.body == {"message": "no"}
    assert g.parse_include_output("HTTP/2.0 204 No Content\nX: y\n\n").body is None


# ---------------------------------------------------------------- real API (this repo)

@pytest.mark.network
def test_known_answers_for_this_repository(tmp_path):
    """Known answers from the API check on 2026-12-06 (docs/v2-plan.md, 3.6)."""
    root = Path(__file__).resolve().parents[2]
    result = g.collect(str(root), str(tmp_path), repo="yaniv-hayun/audit-evidence-kit")
    s = status(result)
    assert [s[c] for c in ("G1", "G2", "G3", "G4", "G5")] == ["pass"] * 5
    assert s["G6"] == "fail" and s["G7"] == "fail"
    assert s["G8"] == "not_applicable"
    assert s["G9"] == "info" and s["G10"] == "pass"
    assert s["G11"] == "fail"          # Dependabot alerts are off
    assert s["G12"] == "pass" and s["G13"] == "not_configured" and s["G14"] == "pass"
    assert s["G17"] == "pass"          # admin-only bypass
    assert s["G16"] in ("warn", "pass")  # depends on pushes in the last month
    assert result["solo_maintainer"] is True


# ---------------------------------------------------------------- CI template and command line

WORKFLOW = Path(__file__).resolve().parents[2] / "skills/security-audit/references/github-evidence-workflow.yml"


def test_ci_workflow_template_is_read_only_and_commits_nothing():
    import yaml
    wf = yaml.safe_load(WORKFLOW.read_text())
    assert wf["permissions"] == {"contents": "read"}
    triggers = wf[True] if True in wf else wf["on"]   # YAML 1.1 reads "on" as true
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    steps = wf["jobs"]["evidence"]["steps"]
    uses = [s["uses"] for s in steps if "uses" in s]
    assert all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u.split(" ")[0]) for u in uses)  # pinned to SHAs
    assert any(u.startswith("actions/upload-artifact@") for u in uses)
    script = " ".join(s.get("run", "") for s in steps)
    assert "git push" not in script and "git commit" not in script
    assert all(s.get("with", {}).get("persist-credentials") is False for s in steps if "checkout" in s.get("uses", ""))


def test_command_line_reports_errors_with_exit_code_2(tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise g.GitHubError("Not logged in to GitHub. Run: gh auth login")
    monkeypatch.setattr(g, "collect", boom)
    assert g.main([str(tmp_path), str(tmp_path / "out")]) == 2
    assert "gh auth login" in capsys.readouterr().out


# ---------------------------------------------------------------- 2.0.1: full lists, G18, access-review items

def test_tickets_get_the_full_list_summary_stays_short(tmp_path):
    routes = good_org()
    routes["graphql:prs"] = [pr(n, reviews=[]) for n in range(1, 21)]
    routes["graphql:commits"] = [commit(f"{n:040d}") for n in range(1, 21)]
    result, _ = run(routes, tmp_path)
    checks = {c["id"]: c["detail"] for c in result["checks"]}
    findings = {f["title"][:3].rstrip(":"): f["evidence"] for f in result["findings"]}
    assert "and 5 more (all in pr-sample.csv)" in checks["G6"] and "#20 " not in checks["G6"]
    assert "#20 (no approval)" in findings["G6"] and "more" not in findings["G6"]
    assert "and 5 more (all in raw/G7-default-branch-commits.json)" in checks["G7"]
    assert "0000000020" in findings["G7"] and "more" not in findings["G7"]


def test_unknown_commit_authors_need_review_g18(tmp_path):
    routes = good_org()
    stranger = commit("c", 1)
    stranger["author"] = {"name": "Yaniv", "user": {"login": "yaniv-fraud-pulse"}}
    unlinked = commit("d", 2)
    unlinked["author"] = {"name": "laptop-user", "user": None}
    bot = commit("e", 2)
    bot["author"] = {"name": "dependabot[bot]", "user": None}
    routes["graphql:commits"] = [commit("a", 1), stranger, unlinked, bot]
    result, _ = run(routes, tmp_path)
    g18 = next(c for c in result["checks"] if c["id"] == "G18")
    assert g18["status"] == "warn"
    assert "yaniv-fraud-pulse (not a collaborator): 1 commit(s)" in g18["detail"]
    assert "laptop-user (git name, not linked to a GitHub account)" in g18["detail"]
    assert "dependabot" not in g18["detail"]
    item = next(f for f in result["findings"] if f["title"].startswith("G18"))
    assert item["issue_type"] == "access-review" and item["severity"] == "low"


def test_known_authors_pass_g18(tmp_path):
    result, _ = run(good_org(), tmp_path)
    assert status(result)["G18"] == "pass"


@pytest.mark.parametrize("a, b, same", [
    ("Amitambr", "Amitambar98", True), ("jdoe", "JDoe2", True), ("alice", "bob", False),
    ("john-smith", "john-smithers", True), ("yaniv-hayun", "yaniv-fraud-pulse", False), ("ab", "abc", False)])
def test_possible_duplicate_accounts(a, b, same):
    assert bool(g.possible_duplicates([a, b])) is same


def test_access_review_items_are_exported_with_stable_ids(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}"].body["owner"]["type"] = "User"
    routes[f"repos/{REPO}/collaborators?affiliation=all"] = Response(200, [
        {"login": "alice", "type": "User", "role_name": "admin", "permissions": {"admin": True, "push": True}},
        {"login": "Amitambr", "type": "User", "role_name": "write", "permissions": {"push": True}},
        {"login": "Amitambar98", "type": "User", "role_name": "write", "permissions": {"push": True}}])
    result, _ = run(routes, tmp_path)
    items = {f["title"]: f for f in result["findings"] if f["issue_type"] == "access-review"}
    assert "Amitambar98 / Amitambr" in items["G9: Possible duplicate accounts"]["evidence"]
    twofa = items["G8: Confirm 2FA for everyone with write access"]
    assert "Amitambar98, Amitambr, alice" in twofa["evidence"]
    again, _ = run(routes, tmp_path / "second")
    assert {f["id"] for f in again["findings"]} == {f["id"] for f in result["findings"]}
    g9 = next(c for c in result["checks"] if c["id"] == "G9")
    assert "Possibly the same person" in g9["detail"]
