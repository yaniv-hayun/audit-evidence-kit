"""Collect SOC 2 / ISO 27001 evidence from GitHub, read-only.

Uses the user's own `gh` login (`gh api`). Every API response is saved under
raw/ exactly as GitHub returned it, so an auditor can re-check each result.
Nothing here ever changes a setting: only GET requests and GraphQL queries.

Layout written by `write_evidence`:

    <results_dir>/evidence/github/<YYYY-MM-DD>/
        raw/*.json        one file per API response
        summary.md        each check: result, details, evidence files, controls
        pr-sample.csv     sampled merged PRs and their approvals (G6)
        manifest.json     SHA-256 of every file, collected_at, gh user, API calls
    <results_dir>/evidence/github/history.csv   one row per run per check

No MCP code lives here, so it can be tested with a fake API (see tests).
"""

import csv
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import scanners

PASS, FAIL, WARN, INFO = "pass", "fail", "warn", "info"
NOT_APPLICABLE, NOT_AVAILABLE, NOT_CONFIGURED, ERROR = "not_applicable", "not_available", "not_configured", "error"
FINDING_STATUSES = {FAIL, NOT_CONFIGURED}   # these become control-failure findings

ADMIN_ROLE_ID = 5          # RepositoryRole actor_id for "admin" in ruleset bypass lists
OLD_ALERT_DAYS = 30
OLD_DEPLOY_KEY_DAYS = 365
MAX_PAGES = 10             # 1,000 items per list: plenty, and keeps rate-limit use bounded


# ---------------------------------------------------------------- check catalogue

@dataclass(frozen=True)
class CheckDef:
    title: str
    severity: str
    soc2: tuple[str, ...]
    iso27001: tuple[str, ...]
    fix: str


CHECKS: dict[str, CheckDef] = {
    "G1": CheckDef("Default branch is protected", "high", ("CC8.1",), ("A.8.32",),
                   "Add a ruleset (Settings > Rules > Rulesets) that targets the default branch."),
    "G2": CheckDef("Reviews required before merge", "high", ("CC8.1",), ("A.8.32", "A.8.25"),
                   "In the default-branch ruleset, enable 'Require a pull request before merging' with at least 1 approval."),
    "G3": CheckDef("Stale approvals dismissed on new commits", "medium", ("CC8.1",), ("A.8.32",),
                   "In the pull request rule, enable 'Dismiss stale pull request approvals when new commits are pushed'."),
    "G4": CheckDef("Force push and branch deletion blocked", "medium", ("CC8.1",), ("A.8.32",),
                   "In the default-branch ruleset, enable 'Block force pushes' and 'Restrict deletions'."),
    "G5": CheckDef("CODEOWNERS present and valid", "low", ("CC8.1",), ("A.5.2",),
                   "Add a CODEOWNERS file (.github/CODEOWNERS) naming who owns each part of the code, and fix any errors GitHub reports."),
    "G6": CheckDef("Merged PRs in the period were approved", "high", ("CC8.1",), ("A.8.32",),
                   "Require an approval from someone other than the author on the latest commit before merging (ruleset: required approvals + 'require approval of the most recent push')."),
    "G7": CheckDef("No direct pushes to the default branch", "high", ("CC8.1",), ("A.8.32",),
                   "Remove direct-push access to the default branch (no bypass for daily work) so every change goes through a pull request."),
    "G8": CheckDef("Organization requires 2FA", "high", ("CC6.1",), ("A.5.17", "A.8.5"),
                   "Organization Settings > Authentication security: enable 'Require two-factor authentication'."),
    "G9": CheckDef("Admins and outside collaborators listed", "low", ("CC6.2", "CC6.3"), ("A.5.15", "A.5.18"),
                   "Review this list in the quarterly access review and remove anyone who no longer needs access."),
    "G10": CheckDef("Deploy keys reviewed", "medium", ("CC6.1",), ("A.5.17",),
                    "Remove or rotate write deploy keys older than one year; prefer read-only keys."),
    "G11": CheckDef("Dependabot alerts on; no old critical/high alerts", "high", ("CC7.1",), ("A.8.8",),
                    "Settings > Code security: enable Dependabot alerts, then fix or dismiss (with a reason) critical/high alerts within 30 days."),
    "G12": CheckDef("Secret scanning and push protection on", "medium", ("CC6.1",), ("A.8.24",),
                    "Settings > Code security: enable Secret scanning and Push protection."),
    "G13": CheckDef("Code scanning on; no old high alerts", "low", ("CC7.1",), ("A.8.8", "A.8.29"),
                    "Settings > Code security: set up Code scanning (CodeQL default setup), then fix high alerts within 30 days."),
    "G14": CheckDef("Actions default token is read-only", "medium", ("CC6.1", "CC8.1"), ("A.8.9",),
                    "Settings > Actions > General > Workflow permissions: choose 'Read repository contents and packages permissions'."),
    "G16": CheckDef("Rule bypasses are rare and explained", "medium", ("CC8.1",), ("A.8.32",),
                    "Write down a reason for each bypass in a monthly review, and stop bypassing for routine changes."),
    "G17": CheckDef("Bypass list is minimal", "medium", ("CC8.1", "CC6.3"), ("A.8.32", "A.8.2"),
                    "Limit the ruleset bypass list to repository/organization admins."),
    "G18": CheckDef("Commit authors are known collaborators", "low", ("CC6.2", "CC6.3"), ("A.5.16", "A.5.18"),
                    "Find out who each unknown author is: a second account or git identity of a collaborator (use "
                    "one identity, linked to the GitHub account), a former collaborator (normal history), or someone "
                    "who pushed with another person's credentials (investigate)."),
}

# Access-review items: not failed controls but questions a person must answer. They
# are exported with the control failures (issue_type access-review) so they get tracked.
REVIEW_ITEMS = {
    "G9-duplicates": ("G9: Possible duplicate accounts", ("CC6.2", "CC6.3"), ("A.5.16", "A.5.18"),
                      "Confirm whether these accounts belong to one person; remove the one that isn't used."),
    "G8-2fa": ("G8: Confirm 2FA for everyone with write access", ("CC6.1",), ("A.5.17", "A.8.5"),
               "Personal-account repositories can't require 2FA: ask each person to confirm 2FA is on "
               "(github.com/settings/security) and keep their confirmation, or move the repository to an "
               "organization that requires 2FA."),
}


# ---------------------------------------------------------------- GitHub access

class GitHubError(RuntimeError):
    pass


@dataclass
class Response:
    status: int
    body: object


@dataclass
class Api:
    """Thin read-only wrapper around `gh api`. Records every call and keeps
    each response so it can be written to raw/ as evidence."""
    raw: dict[str, dict] = field(default_factory=dict)
    calls: list[dict] = field(default_factory=list)

    def _run(self, args: list[str], stdin: str | None = None) -> Response:
        try:
            proc = subprocess.run(["gh", "api", "--include", *args], input=stdin,
                                  capture_output=True, text=True, timeout=60)
        except FileNotFoundError as exc:
            raise GitHubError("GitHub CLI (gh) is not installed. Install it with: brew install gh") from exc
        except subprocess.TimeoutExpired as exc:
            raise GitHubError(f"gh api timed out: {' '.join(args[:1])}") from exc
        return parse_include_output(proc.stdout, proc.stderr)

    def _record(self, name: str, url: str, resp: Response, method: str = "GET") -> None:
        at = now_iso()
        self.calls.append({"method": method, "url": url, "status": resp.status, "at": at})
        entry = {"url": url, "status": resp.status, "collected_at": at, "body": resp.body}
        if name in self.raw:  # paginated: keep every page
            prev = self.raw[name]
            pages = prev["pages"] if "pages" in prev else [prev]
            self.raw[name] = {"pages": pages + [entry]}
        else:
            self.raw[name] = entry

    def get(self, path: str, name: str) -> Response:
        resp = self._run([path])
        self._record(name, "https://api.github.com/" + path, resp)
        return resp

    def get_all(self, path: str, name: str, key: str | None = None) -> Response:
        """Follow page=N until a short page. `key` for responses that wrap the
        list (e.g. {"total_count":.., "workflow_runs":[..]})."""
        items, sep = [], "&" if "?" in path else "?"
        for page in range(1, MAX_PAGES + 1):
            resp = self.get(f"{path}{sep}per_page=100&page={page}", name)
            if resp.status != 200:
                return resp if page == 1 else Response(200, items)
            batch = resp.body.get(key, []) if key else resp.body
            if not isinstance(batch, list):
                return resp
            items.extend(batch)
            if len(batch) < 100:
                break
        return Response(200, items)

    def graphql(self, query: str, variables: dict, name: str) -> Response:
        resp = self._run(["graphql", "--input", "-"], stdin=json.dumps({"query": query, "variables": variables}))
        self.calls.append({"method": "POST", "url": "https://api.github.com/graphql", "status": resp.status,
                           "at": now_iso(), "variables": variables})
        entry = {"url": "https://api.github.com/graphql", "query": " ".join(query.split()),
                 "variables": variables, "status": resp.status, "collected_at": now_iso(), "body": resp.body}
        if name in self.raw:
            prev = self.raw[name]
            self.raw[name] = {"pages": (prev["pages"] if "pages" in prev else [prev]) + [entry]}
        else:
            self.raw[name] = entry
        if resp.status == 200 and isinstance(resp.body, dict) and resp.body.get("errors") and not resp.body.get("data"):
            return Response(400, resp.body)
        return resp


def parse_include_output(stdout: str, stderr: str = "") -> Response:
    """`gh api --include` prints the status line, headers, a blank line, then
    the body. On HTTP errors gh still prints all of that (and exits 1)."""
    m = re.match(r"HTTP/[\d.]+ (\d{3})", stdout)
    if not m:
        msg = stderr.strip() or stdout.strip() or "no output"
        if "auth login" in msg or "not logged" in msg.lower():
            raise GitHubError("Not logged in to GitHub. Run: gh auth login")
        raise GitHubError(f"gh api failed: {msg[:300]}")
    status = int(m.group(1))
    parts = re.split(r"\r?\n\r?\n", stdout, maxsplit=1)
    text = parts[1].strip() if len(parts) > 1 else ""
    try:
        body = json.loads(text) if text else None
    except json.JSONDecodeError:
        body = text
    return Response(status, body)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def message(resp: Response) -> str:
    return resp.body.get("message", "") if isinstance(resp.body, dict) else str(resp.body or "")


def detect_repo(path: str) -> str:
    """owner/name of the GitHub repo that `path` belongs to (its git remote)."""
    try:
        path = str(scanners.resolve_root(path))   # a missing cwd would look like "gh is not installed"
    except ValueError as exc:
        raise GitHubError(str(exc)) from exc
    try:
        proc = subprocess.run(["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
                              cwd=path, capture_output=True, text=True, timeout=60)
    except FileNotFoundError as exc:
        raise GitHubError("GitHub CLI (gh) is not installed. Install it with: brew install gh") from exc
    except NotADirectoryError as exc:
        raise GitHubError(f"Not a folder: {path}") from exc
    repo = proc.stdout.strip()
    if proc.returncode != 0 or "/" not in repo:
        raise GitHubError(f"Can't find a GitHub repository for {path}: {proc.stderr.strip()[:300]} "
                          "(the folder needs a git remote on github.com, and gh must be logged in)")
    return repo


# ---------------------------------------------------------------- the collector

@dataclass
class Check:
    id: str
    status: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    data: dict = field(default_factory=dict)   # structured extras (lists, counts) for summary.md

    def as_dict(self) -> dict:
        d = CHECKS[self.id]
        return {"id": self.id, "title": d.title, "status": self.status, "detail": self.detail,
                "evidence": self.evidence, "soc2": list(d.soc2), "iso27001": list(d.iso27001), **(
                    {"data": self.data} if self.data else {})}


PR_QUERY = """
query($q: String!, $n: Int!, $after: String) {
  search(query: $q, type: ISSUE, first: $n, after: $after) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes { ... on PullRequest {
      number title url mergedAt headRefOid
      author { login } mergedBy { login }
      reviews(first: 50, states: APPROVED) { nodes { author { login } submittedAt commit { oid } } }
    } }
  }
}"""

COMMITS_QUERY = """
query($owner: String!, $name: String!, $ref: String!, $since: GitTimestamp!, $after: String) {
  repository(owner: $owner, name: $name) {
    ref(qualifiedName: $ref) { target { ... on Commit {
      history(first: 100, since: $since, after: $after) {
        totalCount
        pageInfo { hasNextPage endCursor }
        nodes {
          oid committedDate messageHeadline
          author { name user { login } }
          associatedPullRequests(first: 5) { nodes { number merged baseRefName } }
        }
      }
    } } }
  }
}"""


class Collector:
    def __init__(self, api: Api, repo: str, period_days: int = 90, sample_size: int = 25,
                 now: datetime | None = None):
        self.api, self.repo = api, repo
        self.owner, self.name = repo.split("/", 1)
        self.period_days, self.sample_size = period_days, sample_size
        self.now = now or datetime.now(timezone.utc)
        self.since = self.now - timedelta(days=period_days)
        self.checks: list[Check] = []
        self.pr_sample: list[dict] = []
        self.notes: list[str] = []
        self.solo = False
        self.collaborator_logins: set[str] | None = None   # G9, used by G18
        self.commits: list[dict] | None = None             # G7, used by G18

    # ------------------------------------------------ helpers
    def add(self, check_id: str, status: str, detail: str, evidence: list[str], **data) -> None:
        self.checks.append(Check(check_id, status, detail, evidence, data))

    def r(self, suffix: str) -> str:
        return f"repos/{self.repo}/{suffix}" if suffix else f"repos/{self.repo}"

    def days_old(self, ts: str | None) -> int:
        t = parse_time(ts)
        return (self.now - t).days if t else 0

    # ------------------------------------------------ run
    def run(self) -> None:
        repo = self.api.get(self.r(""), "repository")
        if repo.status == 404:
            raise GitHubError(f"Repository {self.repo} not found, or the gh login can't see it")
        if repo.status != 200:
            raise GitHubError(f"Can't read {self.repo}: HTTP {repo.status} {message(repo)}")
        self.repo_info = repo.body
        self.branch = repo.body["default_branch"]
        self.is_org = repo.body.get("owner", {}).get("type") == "Organization"
        self.private = bool(repo.body.get("private"))

        for step in (self.branch_rules, self.codeowners, self.access, self.pull_requests,
                     self.direct_pushes, self.commit_authors, self.org_2fa, self.deploy_keys, self.dependabot,
                     self.secret_scanning, self.code_scanning, self.actions, self.bypasses):
            try:
                step()
            except GitHubError:
                raise
            except Exception as exc:  # one broken check must not stop the evidence run
                self.notes.append(f"{step.__name__} failed unexpectedly: {exc}")
        order = {cid: i for i, cid in enumerate(CHECKS)}
        self.checks.sort(key=lambda c: order[c.id])

    # ------------------------------------------------ G1-G4, G17
    def branch_rules(self) -> None:
        eff = self.api.get(self.r(f"rules/branches/{self.branch}"), "G1-effective-rules")
        rules = eff.body if eff.status == 200 and isinstance(eff.body, list) else []
        classic = self.api.get(self.r(f"branches/{self.branch}/protection"), "G1-classic-protection")
        cp = classic.body if classic.status == 200 and isinstance(classic.body, dict) else None
        ev = ["G1-effective-rules.json", "G1-classic-protection.json"]

        types = {r["type"] for r in rules}
        pr_rules = [r.get("parameters", {}) for r in rules if r["type"] == "pull_request"]
        cp_reviews = (cp or {}).get("required_pull_request_reviews") or {}

        # G1
        if rules or cp:
            src = []
            if rules:
                src.append(f"{len({r.get('ruleset_id') for r in rules})} ruleset(s), rules: {', '.join(sorted(types))}")
            if cp:
                src.append("classic branch protection")
            self.add("G1", PASS, f"'{self.branch}' is protected by " + " and ".join(src) + ".", ev)
        else:
            self.add("G1", FAIL, f"No ruleset or branch protection applies to '{self.branch}'.", ev)

        # G2
        count = max([p.get("required_approving_review_count", 0) for p in pr_rules]
                    + [cp_reviews.get("required_approving_review_count", 0)])
        extras = []
        if any(p.get("require_last_push_approval") for p in pr_rules) or cp_reviews.get("require_last_push_approval"):
            extras.append("approval of the most recent push required")
        if any(p.get("require_code_owner_review") for p in pr_rules) or cp_reviews.get("require_code_owner_reviews"):
            extras.append("code owner review required")
        if count >= 1:
            self.add("G2", PASS, f"{count} approval(s) required before merge"
                     + (f"; {', '.join(extras)}" if extras else "") + ".", ev)
        elif pr_rules or cp_reviews:
            self.add("G2", FAIL, "Pull requests are required, but with 0 approvals.", ev)
        else:
            self.add("G2", FAIL, "No pull request / review requirement on the default branch.", ev)

        # G3
        if any(p.get("dismiss_stale_reviews_on_push") for p in pr_rules) or cp_reviews.get("dismiss_stale_reviews"):
            self.add("G3", PASS, "Stale approvals are dismissed when new commits are pushed.", ev)
        else:
            self.add("G3", FAIL, "Approvals stay valid after new commits are pushed.", ev)

        # G4
        no_force = "non_fast_forward" in types or (cp is not None and not (cp.get("allow_force_pushes") or {}).get("enabled"))
        no_delete = "deletion" in types or (cp is not None and not (cp.get("allow_deletions") or {}).get("enabled"))
        if no_force and no_delete:
            self.add("G4", PASS, "Force pushes and branch deletion are both blocked.", ev)
        else:
            missing = [w for w, ok in (("force pushes", no_force), ("deletion", no_delete)) if not ok]
            self.add("G4", FAIL, f"Not blocked: {' and '.join(missing)}.", ev)

        # G17: who can bypass the rules
        self.bypass_check(rules, cp)

    def bypass_check(self, rules: list[dict], cp: dict | None) -> None:
        ids = sorted({r["ruleset_id"] for r in rules if r.get("ruleset_id")})
        if not ids:
            if cp:
                admins = not (cp.get("enforce_admins") or {}).get("enabled")
                self.add("G17", INFO, "Classic branch protection only: "
                         + ("admins can bypass it (enforce_admins is off)." if admins else
                            "admins are included (enforce_admins is on): nobody can bypass."),
                         ["G1-classic-protection.json"])
            else:
                self.add("G17", NOT_APPLICABLE, "No rules apply to the default branch, so there is nothing to bypass.", [])
            return
        actors, ev, hidden = [], [], []
        for rid in ids:
            name = f"G17-ruleset-{rid}"
            resp = self.api.get(self.r(f"rulesets/{rid}"), name)
            ev.append(f"{name}.json")
            if resp.status != 200 or "bypass_actors" not in (resp.body or {}):
                hidden.append(str(rid))
                continue
            for a in resp.body["bypass_actors"]:
                actors.append({**a, "ruleset": resp.body.get("name", rid)})
        if hidden and not actors:
            self.add("G17", NOT_AVAILABLE, f"Can't read the bypass list of ruleset(s) {', '.join(hidden)} "
                     "(needs admin access to the repository, or org admin for org rulesets).", ev)
            return

        def is_admin(a: dict) -> bool:
            return (a.get("actor_type") == "OrganizationAdmin"
                    or (a.get("actor_type") == "RepositoryRole" and a.get("actor_id") == ADMIN_ROLE_ID))

        described = [f"{actor_label(a)} ({a.get('bypass_mode', '?')}, ruleset '{a['ruleset']}')" for a in actors]
        others = [actor_label(a) for a in actors if not is_admin(a)]
        if not actors:
            self.add("G17", PASS, "Nobody can bypass the rules (empty bypass list).", ev, actors=[])
        elif others:
            self.add("G17", FAIL, f"Non-admin actors can bypass the rules: {', '.join(others)}. "
                     f"Full list: {'; '.join(described)}.", ev, actors=described)
        else:
            self.add("G17", PASS, f"Only admins can bypass: {'; '.join(described)}. "
                     "Every bypass is logged in rule insights (see G16).", ev, actors=described)

    # ------------------------------------------------ G5
    def codeowners(self) -> None:
        resp = self.api.get(self.r("codeowners/errors"), "G5-codeowners-errors")
        ev = ["G5-codeowners-errors.json"]
        if resp.status == 404:
            self.add("G5", FAIL, "No CODEOWNERS file in .github/, the root, or docs/.", ev)
        elif resp.status == 200:
            errors = (resp.body or {}).get("errors", [])
            if errors:
                lines = "; ".join(f"line {e.get('line')}: {e.get('message', e.get('kind', ''))}".strip()
                                  for e in errors[:10])
                self.add("G5", FAIL, f"CODEOWNERS has {len(errors)} error(s): {lines}", ev)
            else:
                self.add("G5", PASS, "CODEOWNERS file present; GitHub reports no errors.", ev)
        else:
            self.add("G5", ERROR, f"HTTP {resp.status}: {message(resp)}", ev)

    # ------------------------------------------------ G9 + solo detection
    def access(self) -> None:
        resp = self.api.get_all(self.r("collaborators?affiliation=all"), "G9-collaborators")
        ev = ["G9-collaborators.json"]
        if resp.status != 200:
            self.add("G9", NOT_AVAILABLE, f"Can't list collaborators (HTTP {resp.status}: {message(resp)}); "
                     "needs push access to the repository.", ev)
            return
        people = [c for c in resp.body if c.get("type") != "Bot"]
        self.collaborator_logins = {c["login"].lower() for c in resp.body}
        admins = sorted(c["login"] for c in people if (c.get("permissions") or {}).get("admin"))
        writers = sorted(c["login"] for c in people if (c.get("permissions") or {}).get("push"))
        outside = []
        if self.is_org:
            out = self.api.get_all(self.r("collaborators?affiliation=outside"), "G9-outside-collaborators")
            ev.append("G9-outside-collaborators.json")
            if out.status == 200:
                outside = sorted(f"{c['login']} ({c.get('role_name', '?')})" for c in out.body)
        self.solo = len(writers) <= 1
        detail = (f"{len(people)} collaborator(s), {len(writers)} with write access. "
                  f"Admins: {', '.join(admins) or 'none'}.")
        if self.is_org:
            detail += f" Outside collaborators: {', '.join(outside) or 'none'}."
        dupes = possible_duplicates([c["login"] for c in people])
        if dupes:
            detail += f" Possibly the same person: {'; '.join(' / '.join(d) for d in dupes)}."
        self.add("G9", INFO, detail, ev, admins=admins, writers=writers, outside_collaborators=outside,
                 collaborators=[f"{c['login']} ({c.get('role_name', '?')})" for c in people],
                 possible_duplicates=[" / ".join(d) for d in dupes])

    # ------------------------------------------------ G6
    def pull_requests(self) -> None:
        q = (f"repo:{self.repo} is:pr is:merged base:{self.branch} "
             f"merged:>={self.since.date().isoformat()} sort:created-asc")
        prs, after, total = [], None, 0
        for _ in range(MAX_PAGES):
            resp = self.api.graphql(PR_QUERY, {"q": q, "n": 100, "after": after}, "G6-merged-prs")
            if resp.status != 200:
                self.add("G6", ERROR, f"Can't list merged PRs: HTTP {resp.status} {message(resp)}", ["G6-merged-prs.json"])
                return
            search = resp.body["data"]["search"]
            total = search["issueCount"]
            prs += [n for n in search["nodes"] if n]
            if not search["pageInfo"]["hasNextPage"]:
                break
            after = search["pageInfo"]["endCursor"]
        prs.sort(key=lambda p: p["mergedAt"])
        sample = even_sample(prs, self.sample_size)
        ev = ["G6-merged-prs.json", "pr-sample.csv"]

        for pr in sample:
            self.pr_sample.append(review_pr(pr))
        failed = [p for p in self.pr_sample if p["result"] != "approved"]
        if not prs:
            self.add("G6", NOT_APPLICABLE, f"No pull requests merged into '{self.branch}' in the last "
                     f"{self.period_days} days.", ev, population=0, sampled=0)
            return
        scope = (f"{total} PR(s) merged in the last {self.period_days} days; {len(sample)} sampled"
                 + (" (spread evenly over the period)" if len(sample) < total else ""))
        if not failed:
            self.add("G6", PASS, f"{scope}: every sampled PR had an independent approval on the final commit.", ev,
                     population=total, sampled=len(sample))
        else:
            def listing(items):
                return ", ".join(f"#{p['number']} ({p['result']})" for p in items)
            more = f" and {len(failed) - 15} more (all in pr-sample.csv)" if len(failed) > 15 else ""
            head = f"{scope}: {len(failed)} lacked an independent approval: "
            self.add("G6", FAIL, f"{head}{listing(failed[:15])}{more}.", ev,
                     population=total, sampled=len(sample), failed=len(failed),
                     full_detail=f"{head}{listing(failed)}.")

    # ------------------------------------------------ G7
    def direct_pushes(self) -> None:
        commits, after, truncated = [], None, False
        for i in range(MAX_PAGES):
            resp = self.api.graphql(COMMITS_QUERY, {"owner": self.owner, "name": self.name,
                                                    "ref": f"refs/heads/{self.branch}",
                                                    "since": self.since.isoformat().replace("+00:00", "Z"),
                                                    "after": after}, "G7-default-branch-commits")
            if resp.status != 200:
                self.add("G7", ERROR, f"Can't list commits: HTTP {resp.status} {message(resp)}",
                         ["G7-default-branch-commits.json"])
                return
            ref = resp.body["data"]["repository"]["ref"]
            hist = ref["target"]["history"] if ref else {"nodes": [], "pageInfo": {"hasNextPage": False}}
            commits += hist["nodes"]
            if not hist["pageInfo"]["hasNextPage"]:
                break
            after = hist["pageInfo"]["endCursor"]
            truncated = i == MAX_PAGES - 1
        ev = ["G7-default-branch-commits.json"]
        self.commits = commits
        direct = [c for c in commits if not any(
            p.get("merged") and p.get("baseRefName") == self.branch
            for p in c["associatedPullRequests"]["nodes"])]
        if truncated:
            self.notes.append(f"G7 checked the newest {len(commits)} commits only (more exist in the period).")
        if not commits:
            self.add("G7", NOT_APPLICABLE, f"No commits on '{self.branch}' in the last {self.period_days} days.", ev)
        elif not direct:
            self.add("G7", PASS, f"All {len(commits)} commit(s) on '{self.branch}' in the period came from merged PRs.", ev)
        else:
            def listing(items):
                return "; ".join(f"{c['oid'][:7]} {c['committedDate'][:10]} {commit_author(c)}: "
                                 f"{c['messageHeadline'][:60]}" for c in items)
            more = (f" and {len(direct) - 15} more (all in raw/G7-default-branch-commits.json)"
                    if len(direct) > 15 else "")
            head = f"{len(direct)} of {len(commits)} commit(s) on '{self.branch}' were pushed directly, not through a PR: "
            self.add("G7", FAIL, f"{head}{listing(direct[:15])}{more}.", ev,
                     direct=[c["oid"] for c in direct], total=len(commits),
                     full_detail=f"{head}{listing(direct)}.")

    # ------------------------------------------------ G18
    def commit_authors(self) -> None:
        ev = ["G7-default-branch-commits.json", "G9-collaborators.json"]
        if self.commits is None or self.collaborator_logins is None:
            self.add("G18", NOT_AVAILABLE, "Needs both the commit list (G7) and the collaborator list (G9).", ev)
            return
        if not self.commits:
            self.add("G18", NOT_APPLICABLE, f"No commits on '{self.branch}' in the last {self.period_days} days.", ev)
            return
        unknown: dict[str, int] = {}
        for c in self.commits:
            login = ((c.get("author") or {}).get("user") or {}).get("login")
            name = (c.get("author") or {}).get("name") or "?"
            if login:
                if login.lower() in self.collaborator_logins or login.endswith("[bot]"):
                    continue
                key = f"{login} (not a collaborator)"
            else:
                if name.endswith("[bot]"):
                    continue
                key = f"{name} (git name, not linked to a GitHub account)"
            unknown[key] = unknown.get(key, 0) + 1
        if not unknown:
            self.add("G18", PASS, f"All {len(self.commits)} commit(s) on '{self.branch}' in the period were "
                     "authored by current collaborators.", ev)
            return
        listed = "; ".join(f"{k}: {n} commit(s)" for k, n in sorted(unknown.items(), key=lambda x: -x[1]))
        self.add("G18", WARN, f"{sum(unknown.values())} of {len(self.commits)} commit(s) on '{self.branch}' were "
                 f"authored by people who aren't current collaborators: {listed}.", ev, unknown=sorted(unknown))

    # ------------------------------------------------ G8
    def org_2fa(self) -> None:
        if not self.is_org:
            self.add("G8", NOT_APPLICABLE, "Personal-account repository: there are no organization settings. "
                     "Check that every person with access has 2FA turned on in their own account.", [])
            return
        resp = self.api.get(f"orgs/{self.owner}", "G8-organization")
        ev = ["G8-organization.json"]
        value = (resp.body or {}).get("two_factor_requirement_enabled") if resp.status == 200 else None
        if value is True:
            self.add("G8", PASS, f"Organization '{self.owner}' requires 2FA for all members.", ev)
        elif value is False:
            self.add("G8", FAIL, f"Organization '{self.owner}' does not require 2FA.", ev)
        else:
            self.add("G8", NOT_AVAILABLE, f"Only organization owners can see the 2FA setting of '{self.owner}'. "
                     "Ask an owner to run this, or check Organization Settings > Authentication security.", ev)

    # ------------------------------------------------ G10
    def deploy_keys(self) -> None:
        resp = self.api.get_all(self.r("keys"), "G10-deploy-keys")
        ev = ["G10-deploy-keys.json"]
        if resp.status != 200:
            self.add("G10", NOT_AVAILABLE, f"Can't list deploy keys (HTTP {resp.status}: {message(resp)}); "
                     "needs admin access.", ev)
            return
        keys = resp.body
        if not keys:
            self.add("G10", PASS, "No deploy keys.", ev)
            return
        listed = [f"{k.get('title', '?')} ({'read-only' if k.get('read_only') else 'WRITE'}, "
                  f"created {str(k.get('created_at', ''))[:10]}, last used {str(k.get('last_used') or 'never')[:10]})"
                  for k in keys]
        old = [k for k in keys if not k.get("read_only") and self.days_old(k.get("created_at")) > OLD_DEPLOY_KEY_DAYS]
        if old:
            self.add("G10", FAIL, f"{len(old)} write deploy key(s) older than one year: "
                     f"{', '.join(k.get('title', '?') for k in old)}. All keys: {'; '.join(listed)}.", ev, keys=listed)
        else:
            self.add("G10", PASS, f"{len(keys)} deploy key(s), no write key older than one year: {'; '.join(listed)}.",
                     ev, keys=listed)

    # ------------------------------------------------ G11
    def dependabot(self) -> None:
        on = self.api.get(self.r("vulnerability-alerts"), "G11-vulnerability-alerts")
        ev = ["G11-vulnerability-alerts.json"]
        if on.status == 404:
            self.add("G11", FAIL, "Dependabot alerts are disabled.", ev)
            return
        if on.status != 204 and on.status != 200:
            self.add("G11", NOT_AVAILABLE, f"Can't read the Dependabot setting (HTTP {on.status}: {message(on)}); "
                     "needs admin access.", ev)
            return
        alerts = self.api.get_all(self.r("dependabot/alerts?state=open&severity=critical,high"), "G11-dependabot-alerts")
        ev.append("G11-dependabot-alerts.json")
        if alerts.status != 200:
            self.add("G11", NOT_AVAILABLE, f"Dependabot alerts are on, but the alert list can't be read "
                     f"(HTTP {alerts.status}: {message(alerts)}).", ev)
            return
        old = [a for a in alerts.body if self.days_old(a.get("created_at")) > OLD_ALERT_DAYS]
        if old:
            listed = ", ".join(f"#{a['number']} {a.get('security_advisory', {}).get('severity', '?')} "
                               f"{(a.get('dependency') or {}).get('package', {}).get('name', '?')} "
                               f"({self.days_old(a.get('created_at'))} days)" for a in old[:15])
            self.add("G11", FAIL, f"{len(old)} critical/high Dependabot alert(s) open more than {OLD_ALERT_DAYS} "
                     f"days: {listed}.", ev, open_high=len(alerts.body), old=len(old))
        else:
            self.add("G11", PASS, f"Dependabot alerts on; {len(alerts.body)} open critical/high alert(s), "
                     f"none older than {OLD_ALERT_DAYS} days.", ev, open_high=len(alerts.body))

    # ------------------------------------------------ G12
    def secret_scanning(self) -> None:
        # Settings only: the alert list returns secrets in plain text, so it is never fetched.
        sa = self.repo_info.get("security_and_analysis") or {}
        ev = ["repository.json"]
        scan = (sa.get("secret_scanning") or {}).get("status")
        push = (sa.get("secret_scanning_push_protection") or {}).get("status")
        if scan is None and push is None:
            why = ("not available on private repositories without GitHub Secret Protection"
                   if self.private else "the setting is only visible to repository admins")
            self.add("G12", NOT_AVAILABLE, f"Secret scanning status unknown: {why}.", ev)
        elif scan == "enabled" and push == "enabled":
            self.add("G12", PASS, "Secret scanning and push protection are both enabled.", ev)
        else:
            self.add("G12", FAIL, f"Secret scanning: {scan or 'unknown'}; push protection: {push or 'unknown'}.", ev)

    # ------------------------------------------------ G13
    def code_scanning(self) -> None:
        resp = self.api.get_all(self.r("code-scanning/alerts?state=open"), "G13-code-scanning-alerts")
        ev = ["G13-code-scanning-alerts.json"]
        msg = message(resp).lower()
        if resp.status == 404 and "no analysis" in msg:
            self.add("G13", NOT_CONFIGURED, "Code scanning is not set up (no analysis found).", ev)
        elif resp.status in (403, 404):
            self.add("G13", NOT_AVAILABLE, f"Code scanning is not available: {message(resp)} "
                     "(private repositories need GitHub Code Security).", ev)
        elif resp.status != 200:
            self.add("G13", ERROR, f"HTTP {resp.status}: {message(resp)}", ev)
        else:
            high = [a for a in resp.body if (a.get("rule") or {}).get("security_severity_level") in ("critical", "high")]
            old = [a for a in high if self.days_old(a.get("created_at")) > OLD_ALERT_DAYS]
            if old:
                listed = ", ".join(f"#{a['number']} {(a.get('rule') or {}).get('id', '?')} "
                                   f"({self.days_old(a.get('created_at'))} days)" for a in old[:15])
                self.add("G13", FAIL, f"{len(old)} high/critical code scanning alert(s) open more than "
                         f"{OLD_ALERT_DAYS} days: {listed}.", ev, open=len(resp.body), old=len(old))
            else:
                self.add("G13", PASS, f"Code scanning on; {len(resp.body)} open alert(s), {len(high)} high/critical, "
                         f"none older than {OLD_ALERT_DAYS} days.", ev, open=len(resp.body))

    # ------------------------------------------------ G14
    def actions(self) -> None:
        perms = self.api.get(self.r("actions/permissions"), "G14-actions-permissions")
        wf = self.api.get(self.r("actions/permissions/workflow"), "G14-workflow-permissions")
        ev = ["G14-actions-permissions.json", "G14-workflow-permissions.json"]
        if perms.status == 200 and perms.body.get("enabled") is False:
            self.add("G14", NOT_APPLICABLE, "GitHub Actions is disabled for this repository.", ev)
            return
        if wf.status != 200:
            self.add("G14", NOT_AVAILABLE, f"Can't read workflow permissions (HTTP {wf.status}: {message(wf)}); "
                     "needs admin access.", ev)
            return
        info = []
        if perms.status == 200:
            info.append(f"allowed actions: {perms.body.get('allowed_actions', '?')}")
            if "sha_pinning_required" in perms.body:
                info.append(f"SHA pinning required: {str(perms.body['sha_pinning_required']).lower()}")
        if "can_approve_pull_request_reviews" in wf.body:
            info.append(f"Actions can approve PRs: {str(wf.body['can_approve_pull_request_reviews']).lower()}")
        extra = f" ({'; '.join(info)})" if info else ""
        if wf.body.get("default_workflow_permissions") == "read":
            self.add("G14", PASS, f"Default GITHUB_TOKEN is read-only{extra}.", ev)
        else:
            self.add("G14", FAIL, f"Default GITHUB_TOKEN has {wf.body.get('default_workflow_permissions')} "
                     f"permissions{extra}.", ev)

    # ------------------------------------------------ G16
    def bypasses(self) -> None:
        resp = self.api.get_all(self.r(f"rulesets/rule-suites?time_period=month&ref=refs/heads/{self.branch}"
                                       "&rule_suite_result=bypass"), "G16-rule-suites-bypass")
        ev = ["G16-rule-suites-bypass.json"]
        if resp.status != 200:
            self.add("G16", NOT_AVAILABLE, f"Rule insights can't be read (HTTP {resp.status}: {message(resp)}).", ev)
            return
        events = [s for s in resp.body if s.get("result") == "bypass"]
        rows = [f"{s.get('pushed_at', '')[:16].replace('T', ' ')} {s.get('actor_name', '?')} "
                f"{str(s.get('before_sha', ''))[:7]}..{str(s.get('after_sha', ''))[:7]}" for s in events]
        if not events:
            self.add("G16", PASS, f"No rule bypasses on '{self.branch}' in the last month.", ev, bypasses=[])
        else:
            actors = sorted({s.get("actor_name", "?") for s in events})
            self.add("G16", WARN, f"{len(events)} bypass(es) of the rules on '{self.branch}' in the last month, "
                     f"by {', '.join(actors)}. Each needs a written reason (monthly bypass review).", ev, bypasses=rows)


# ---------------------------------------------------------------- PR review logic

def even_sample(items: list, k: int) -> list:
    """k items spread evenly over the list (deterministic, covers the whole
    period, and the same input always gives the same sample)."""
    n = len(items)
    if k <= 0 or n <= k:
        return list(items)
    if k == 1:
        return [items[n // 2]]
    idx = sorted({round(i * (n - 1) / (k - 1)) for i in range(k)})
    return [items[i] for i in idx]


def review_pr(pr: dict) -> dict:
    """An approval counts if it comes from someone other than the author and
    was given on the PR's final commit (so nothing was pushed after it)."""
    author = (pr.get("author") or {}).get("login") or "ghost"
    reviews = pr.get("reviews", {}).get("nodes", [])
    independent = [r for r in reviews if ((r.get("author") or {}).get("login") or "ghost") != author]
    on_head = [r for r in independent if (r.get("commit") or {}).get("oid") == pr.get("headRefOid")]
    if on_head:
        result = "approved"
    elif independent:
        result = "approved before last push"
    elif reviews:
        result = "self-approved only"
    else:
        result = "no approval"
    use = on_head or independent
    return {"number": pr["number"], "title": pr.get("title", ""), "url": pr.get("url", ""),
            "author": author, "merged_by": (pr.get("mergedBy") or {}).get("login") or "",
            "merged_at": pr.get("mergedAt", ""),
            "approvers": ", ".join(sorted({(r.get("author") or {}).get("login") or "ghost" for r in use})),
            "approved_at": max((r.get("submittedAt") or "" for r in use), default=""),
            "result": result}


def commit_author(c: dict) -> str:
    author = c.get("author") or {}
    return (author.get("user") or {}).get("login") or author.get("name") or "?"


def possible_duplicates(logins: list[str]) -> list[tuple[str, str]]:
    """Pairs of logins that look like one person's two accounts (amitambr / Amitambar98):
    same letters once case, digits and punctuation are dropped, or a long shared start."""
    def norm(login: str) -> str:
        return re.sub(r"[^a-z]", "", login.lower())
    pairs = []
    for i, a in enumerate(logins):
        for b in logins[i + 1:]:
            x, y = norm(a), norm(b)
            if not x or not y:
                continue
            common = len(next((x[:k] for k in range(min(len(x), len(y)), 0, -1) if x[:k] == y[:k]), ""))
            if x == y or (common >= 6 and common >= 0.75 * min(len(x), len(y))):
                pairs.append(tuple(sorted((a, b), key=str.lower)))
    return pairs


def actor_label(a: dict) -> str:
    t, i = a.get("actor_type"), a.get("actor_id")
    if t == "RepositoryRole":
        return {5: "repository admin", 4: "write role", 2: "maintain role", 1: "read role"}.get(i, f"repository role {i}")
    if t == "OrganizationAdmin":
        return "organization admin"
    return f"{t} {i}"


# ---------------------------------------------------------------- findings

def findings_from(repo: str, checks: list[dict], solo: bool) -> list[dict]:
    """Failed checks as confirmed findings (issue_type control-failure), ready
    for export_findings, then access-review items (issue_type access-review).
    The ID depends only on repo + check, so the same failing control keeps its
    ID (and ticket) month after month."""
    return control_failures(repo, checks, solo) + review_items(repo, checks)


def review_items(repo: str, checks: list[dict]) -> list[dict]:
    by_id = {c["id"]: c for c in checks}
    items = []   # (key or check id, title, soc2, iso, fix, evidence)
    g18 = by_id.get("G18")
    if g18 and g18["status"] == WARN:
        d = CHECKS["G18"]
        items.append(("G18", f"G18: {d.title}", d.soc2, d.iso27001, d.fix, g18["detail"]))
    g9 = by_id.get("G9") or {}
    if dupes := (g9.get("data") or {}).get("possible_duplicates"):
        t, soc2, iso, fix = REVIEW_ITEMS["G9-duplicates"]
        items.append(("G9-duplicates", t, soc2, iso, fix, "Logins that look like one person: " + "; ".join(dupes) + "."))
    g8 = by_id.get("G8") or {}
    writers = (g9.get("data") or {}).get("writers")
    if g8.get("status") == NOT_APPLICABLE and writers:
        t, soc2, iso, fix = REVIEW_ITEMS["G8-2fa"]
        items.append(("G8-2fa", t, soc2, iso, fix,
                      f"Personal-account repository; people with write access: {', '.join(writers)}."))
    return [{
        "id": scanners.fingerprint("access-review", f"github:{repo}", key, key),
        "title": title, "severity": "low", "issue_type": "access-review", "file": f"github:{repo}", "line": None,
        "source": f"github evidence {key.split('-')[0]}", "evidence": evidence,
        "why": f"Auditors ask for a documented access review for SOC 2 {', '.join(soc2)} / ISO 27001 {', '.join(iso)}.",
        "fix": fix, "soc2": list(soc2), "iso27001": list(iso),
    } for key, title, soc2, iso, fix, evidence in items]


def control_failures(repo: str, checks: list[dict], solo: bool) -> list[dict]:
    out = []
    for c in checks:
        if c["status"] not in FINDING_STATUSES:
            continue
        d = CHECKS[c["id"]]
        why = f"Auditors test this control for SOC 2 {', '.join(d.soc2)} / ISO 27001 {', '.join(d.iso27001)}."
        fix = d.fix
        severity = d.severity
        if solo and c["id"] in ("G6", "G7"):
            severity = "medium"
            why += (" With one maintainer, independent review is not possible: auditors accept compensating "
                    "controls instead.")
            fix = ("Compensating controls for a one-person team: required CI checks before merge, a written monthly "
                   "review of bypasses (G16), and a second reviewer as soon as a second engineer joins.")
        out.append({
            "id": scanners.fingerprint("control-failure", f"github:{repo}", c["id"], c["id"]),
            "title": f"{c['id']}: {d.title}",
            "severity": severity,
            "issue_type": "control-failure",
            "file": f"github:{repo}",
            "line": None,
            "source": f"github evidence {c['id']}",
            "evidence": (c.get("data") or {}).get("full_detail") or c["detail"],   # tickets get the whole list
            "why": why,
            "fix": fix,
            "soc2": list(d.soc2),
            "iso27001": list(d.iso27001),
        })
    return out


# ---------------------------------------------------------------- writing evidence

LIMITS = [
    "GitHub only shows current settings. Settings before the first run can't be proven (the organization "
    "audit log needs GitHub Enterprise); evidence starts with the first run, which is why history.csv matters.",
    "Rule insights (G16) go back about one month.",
    "Personal-account repositories have no organization settings: G8 is not applicable.",
    "Secret scanning and code scanning may be unavailable on private repositories without GitHub's paid "
    "security products: reported as 'not available', not as a failure.",
    "G6 checks a sample of merged PRs, spread evenly over the period (see pr-sample.csv for the population size).",
    "Secret-scanning alerts are never downloaded: GitHub's API returns the secret values in plain text.",
]

STATUS_LABEL = {PASS: "✅ pass", FAIL: "❌ fail", WARN: "⚠️ review", INFO: "ℹ️ info",
                NOT_APPLICABLE: "➖ n/a", NOT_AVAILABLE: "➖ not available",
                NOT_CONFIGURED: "❌ not configured", ERROR: "❗ error"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def md_escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def write_evidence(results_dir: str, result: dict, raw: dict[str, dict], calls: list[dict]) -> dict:
    base = Path(results_dir).expanduser().resolve() / "evidence" / "github"
    stamp = result["collected_at"][:10]
    folder = base / stamp
    if folder.exists():  # second run on the same day: keep both
        folder = base / result["collected_at"].replace(":", "").replace("-", "")[:15]
    (folder / "raw").mkdir(parents=True, exist_ok=True)

    for name, entry in raw.items():
        (folder / "raw" / f"{name}.json").write_text(json.dumps(entry, indent=2, ensure_ascii=False))

    with (folder / "pr-sample.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["number", "title", "author", "approvers", "approved_at", "merged_by", "merged_at", "result", "url"])
        for p in result["pr_sample"]:
            w.writerow([p["number"], p["title"], p["author"], p["approvers"], p["approved_at"], p["merged_by"],
                        p["merged_at"], p["result"], p["url"]])

    (folder / "summary.md").write_text(render_summary(result))

    files = sorted(p for p in folder.rglob("*") if p.is_file())
    manifest = {
        "tool": "audit-evidence-kit collect_github_evidence",
        "repository": result["repository"],
        "default_branch": result["default_branch"],
        "collected_at": result["collected_at"],
        "gh_user": result["gh_user"],
        "period": {"days": result["period_days"], "since": result["since"]},
        "read_only": True,
        "api_calls": calls,
        "files": [{"path": str(p.relative_to(folder)), "sha256": sha256(p), "bytes": p.stat().st_size}
                  for p in files],
    }
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2))

    history = base / "history.csv"
    new = not history.exists()
    with history.open("a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(["collected_at", "repository", "check", "title", "status", "detail", "evidence_folder"])
        for c in result["checks"]:
            w.writerow([result["collected_at"], result["repository"], c["id"], c["title"], c["status"],
                        c["detail"][:300], folder.name])
    return {"folder": str(folder), "summary": str(folder / "summary.md"), "manifest": str(folder / "manifest.json"),
            "history": str(history), "pr_sample": str(folder / "pr-sample.csv")}


def render_summary(result: dict) -> str:
    checks = result["checks"]
    counts = {s: sum(c["status"] == s for c in checks) for s in STATUS_LABEL}
    lines = [
        f"# GitHub evidence: {result['repository']}",
        "",
        f"- **Collected:** {result['collected_at']} (UTC) by GitHub user `{result['gh_user']}`",
        f"- **Default branch:** `{result['default_branch']}`",
        f"- **Period:** last {result['period_days']} days (since {result['since'][:10]})",
        f"- **Method:** read-only GitHub API calls; every response is in `raw/`, hashed in `manifest.json`",
        f"- **Result:** {counts[PASS]} pass · {counts[FAIL] + counts[NOT_CONFIGURED]} fail · "
        f"{counts[WARN]} to review · {counts[INFO]} info · "
        f"{counts[NOT_APPLICABLE] + counts[NOT_AVAILABLE]} n/a · {counts[ERROR]} error",
        "",
    ]
    if result["solo_maintainer"]:
        lines += [
            "> **One maintainer.** Only one person has write access, so independent review is not possible: "
            "GitHub doesn't let authors approve their own pull requests, and every merge needs a bypass. "
            "G6 and G7 fail for that reason, not because of carelessness. Auditors accept compensating "
            "controls for very small teams: required CI checks before merge, a written monthly review of "
            "bypasses (G16), and a second reviewer as soon as there is a second engineer.",
            "",
        ]
    lines += ["| # | Check | Result | SOC 2 | ISO 27001:2022 | Evidence |", "|---|---|---|---|---|---|"]
    for c in checks:
        ev = ", ".join(f"[{e}]({e if e.endswith('.csv') else 'raw/' + e})" for e in c["evidence"]) or "—"
        lines.append(f"| {c['id']} | {md_escape(c['title'])} | {STATUS_LABEL[c['status']]} | "
                     f"{', '.join(c['soc2'])} | {', '.join(c['iso27001'])} | {ev} |")
    lines += ["", "## Details", ""]
    for c in checks:
        lines += [f"### {c['id']}: {c['title']} — {STATUS_LABEL[c['status']]}", "", md_escape(c["detail"]), ""]
        data = c.get("data") or {}
        if c["id"] == "G16" and data.get("bypasses"):
            lines += ["| When (UTC) / who / commits | Reason (fill in) |", "|---|---|"]
            lines += [f"| {md_escape(b)} | |" for b in data["bypasses"]]
            lines.append("")
        if c["id"] == "G9" and data.get("collaborators"):
            lines += ["Collaborators: " + ", ".join(data["collaborators"]), ""]
    if result["pr_sample"]:
        lines += ["## Sampled pull requests (G6)", "",
                  "| PR | Author | Approvers | Approved at | Merged at | Result |", "|---|---|---|---|---|---|"]
        for p in result["pr_sample"]:
            lines.append(f"| [#{p['number']}]({p['url']}) | {p['author']} | {p['approvers'] or '—'} | "
                         f"{p['approved_at'] or '—'} | {p['merged_at']} | {p['result']} |")
        lines.append("")
    if result["notes"]:
        lines += ["## Notes", ""] + [f"- {n}" for n in result["notes"]] + [""]
    lines += ["## Limits", ""] + [f"- {lim}" for lim in LIMITS] + [""]
    return "\n".join(lines)


# ---------------------------------------------------------------- entry point

def gh_user(api: Api) -> str:
    resp = api._run(["user"])
    if resp.status == 401:
        raise GitHubError("The gh login has expired. Run: gh auth login")
    return (resp.body or {}).get("login", "unknown") if resp.status == 200 else "unknown"


def collect(path: str, results_dir: str, period_days: int = 90, sample_size: int = 25,
            repo: str | None = None, api: Api | None = None, now: datetime | None = None) -> dict:
    if period_days < 1 or sample_size < 1:
        raise ValueError("period_days and sample_size must be at least 1")
    api = api or Api()
    repo = repo or detect_repo(path)
    user = gh_user(api)
    col = Collector(api, repo, period_days, sample_size, now)
    col.run()
    checks = [c.as_dict() for c in col.checks]
    result = {
        "repository": repo,
        "default_branch": col.branch,
        "collected_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "gh_user": user,
        "period_days": period_days,
        "since": col.since.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "solo_maintainer": col.solo,
        "checks": checks,
        "pr_sample": col.pr_sample,
        "notes": col.notes,
    }
    files = write_evidence(results_dir, result, api.raw, api.calls)
    findings = findings_from(repo, checks, col.solo)
    summary = {s: sum(c["status"] == s for c in checks) for s in STATUS_LABEL}
    return {**{k: result[k] for k in ("repository", "default_branch", "collected_at", "gh_user",
                                      "period_days", "solo_maintainer")},
            "summary": {k: v for k, v in summary.items() if v},
            "checks": [{k: c[k] for k in ("id", "title", "status", "detail")} for c in checks],
            "findings": findings, "files": files, "notes": col.notes, "limits": LIMITS}


# ---------------------------------------------------------------- command line (for the monthly CI job)

def main(argv: list[str] | None = None) -> int:
    """`python github_evidence.py <path> <results_dir>`: the same collection
    without Claude, for the optional monthly workflow. Failed checks are
    evidence, not errors, so the exit code is 0 unless collection itself fails."""
    import argparse
    parser = argparse.ArgumentParser(description="Collect read-only SOC 2 / ISO 27001 evidence from GitHub.")
    parser.add_argument("path", help="project folder (its git remote names the repository)")
    parser.add_argument("results_dir", help="where evidence/github/ is written")
    parser.add_argument("--period-days", type=int, default=90)
    parser.add_argument("--sample-size", type=int, default=25)
    parser.add_argument("--repo", help="owner/name, instead of the git remote")
    args = parser.parse_args(argv)
    try:
        result = collect(args.path, args.results_dir, args.period_days, args.sample_size, args.repo)
    except (GitHubError, ValueError) as exc:
        print(f"error: {exc}")
        return 2
    for c in result["checks"]:
        print(f"{c['id']:>4}  {c['status']:<15} {c['title']}")
    print(f"\nEvidence: {result['files']['folder']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
