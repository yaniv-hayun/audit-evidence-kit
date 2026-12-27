"""audit-evidence-kit MCP server.

Tools:
  - scan_secrets:        hard-coded secrets in current files (gitleaks)
  - scan_git_history:    secrets in past commits (gitleaks)
  - scan_code:           code vulnerabilities (semgrep)
  - scan_dependencies:   vulnerable packages + license risks (osv-scanner)
  - scan_infrastructure: Dockerfile / Terraform / Kubernetes misconfig (trivy)
  - run_all_scans:       all of the above, plus a summary
  - list_endpoints:      every Flask route, for checking authentication
  - export_findings:     CSV + Jira / Linear / Asana / monday import files
  - detect_branding:     logo + brand colors from the company website
  - save_branding:       confirmed logo, colors, font for all documents
  - generate_document:   branded .docx policy / template
  - check_setup:         which outside tools are installed, gh login and scopes
  - collect_github_evidence: read-only SOC 2 / ISO 27001 evidence from GitHub
  - compare_runs:        new / fixed / still open since the last export
  - capture_github_screenshots: optional dated screenshots of the GitHub pages
  - collect_aws_evidence: read-only SOC 2 / ISO 27001 evidence from AWS
  - collect_gcp_evidence: read-only SOC 2 / ISO 27001 evidence from Google Cloud
  - plan_cloud_screenshots / add_cloud_screenshots: dated AWS / Google Cloud console screenshots (Claude in Chrome)
  - build_evidence_index: one index mapping the auditor's requests to the evidence files

Tools are thin wrappers: the real work lives in scanners.py, exporters.py,
github_evidence.py, aws_evidence.py, gcp_evidence.py, screenshots.py, setup_check.py, run_history.py and
evidence_index.py.
"""

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, NotRequired, TypedDict

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

import aws_evidence
import branding
import cloud_screenshots
import documents
import evidence_index
import exporters
import gcp_evidence
import github_evidence
import run_history
import scanners
import screenshots
import setup_check

mcp = MCPServer("audit-evidence-kit")

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__"}


# Typed return values become an output schema: Claude knows the exact fields
# before it calls the tool. A bare `dict` gives the SDK nothing to describe.
class Finding(TypedDict):
    id: str          # stable across re-runs (see scanners.fingerprint)
    scanner: str
    rule: str
    issue_type: str
    severity: str
    file: str
    line: int | None
    message: str
    evidence: str


class Summary(TypedDict):
    total: int
    high: int
    medium: int
    low: int


class ScanReport(TypedDict):
    scanned_at: str
    scanners: dict[str, str]
    summary: Summary
    findings: list[Finding]
    errors: dict[str, str]


@mcp.tool()
def scan_secrets(path: str) -> list[Finding]:
    """Scan a folder for hard-coded secrets (API keys, tokens, passwords,
    private keys) using gitleaks. Secrets in the results are masked.
    Returns normalized findings."""
    return scanners.add_ids(scanners.run_gitleaks(require_folder(path)))


@mcp.tool()
def scan_code(path: str) -> list[Finding]:
    """Scan a folder's source code for vulnerabilities (injection, weak
    crypto, debug mode, sensitive logging, and more) using semgrep. Works for
    most languages. Returns normalized findings, one per bug per line."""
    return scanners.add_ids(scanners.run_semgrep(require_folder(path)))


@mcp.tool()
def scan_git_history(path: str) -> list[Finding]:
    """Scan the git history of a folder for secrets that were committed in
    the past, even if they were later deleted. Secrets are masked. Returns
    one finding per secret, listing the commits that contain it."""
    return scanners.add_ids(scanners.run_gitleaks_history(require_folder(path)))


@mcp.tool()
def scan_dependencies(path: str) -> list[Finding]:
    """Check a folder's dependency files (requirements.txt, package-lock.json,
    go.mod, ...) using osv-scanner for (1) packages with known CVEs, with the
    version that fixes them, and (2) license risks: copyleft or unknown
    licenses."""
    return scanners.add_ids(scanners.run_osv(require_folder(path)))


@mcp.tool()
def scan_infrastructure(path: str) -> list[Finding]:
    """Scan infrastructure-as-code and container files (Dockerfile,
    Terraform, Kubernetes, CloudFormation, Helm) for misconfigurations such
    as containers running as root, public storage buckets, or open firewall
    rules, using trivy."""
    return scanners.add_ids(scanners.run_trivy_config(require_folder(path)))


@mcp.tool()
def run_all_scans(path: str) -> ScanReport:
    """Run every scanner on a folder: secrets (current files and git history),
    code, dependencies and licenses, and infrastructure config. Use this first
    in a security audit. Returns findings, a summary, and any scanner that
    failed (the others still run). Findings are leads, not verdicts: confirm
    each one by reading the code."""
    path = require_folder(path)
    findings, errors = [], {}
    for name, run in [("gitleaks", scanners.run_gitleaks),
                      ("gitleaks-history", scanners.run_gitleaks_history),
                      ("semgrep", scanners.run_semgrep),
                      ("osv-scanner", scanners.run_osv),
                      ("trivy", scanners.run_trivy_config)]:
        try:
            findings.extend(run(path))
        except Exception as exc:  # one broken scanner shouldn't stop the audit
            errors[name] = str(exc)

    findings = scanners.add_ids(scanners.mask_secret_lines(scanners.dedupe(findings)))  # merge, mask, ID
    summary = {sev: sum(f["severity"] == sev for f in findings)
               for sev in ("high", "medium", "low")}
    return {"scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scanners": scanners.scanner_versions(),
            "summary": {"total": len(findings), **summary},
            "findings": findings, "errors": errors}


class ConfirmedFinding(TypedDict):
    """A finding after Claude's triage: what goes into the report and tickets."""
    id: NotRequired[str]   # from run_all_scans; omit for manual-review findings
    title: str
    severity: Literal["high", "medium", "low"]
    issue_type: str
    file: str
    line: int | None
    source: str            # e.g. "semgrep (sql-injection)" or "manual review"
    evidence: str          # secrets must already be masked
    why: str
    fix: str
    soc2: list[str]        # e.g. ["CC6.1", "CC6.3"]
    iso27001: list[str]    # e.g. ["A.5.15", "A.8.5"]


class ExportedId(TypedDict):
    title: str
    id: str


class ExportResult(TypedDict):
    output_dir: str
    files: list[str]
    ids: list[ExportedId]
    since_last_run: str


DEFAULT_RESULTS_DIR = "audit-results"


def require_absolute(results_dir: str) -> str:
    """The server runs from the plugin's install folder, so a relative path
    would put files there, not in the user's project. Insist on the absolute
    output_dir that export_findings returns."""
    if not Path(results_dir).expanduser().is_absolute():
        raise ToolError(f"results_dir must be an absolute path (use output_dir from export_findings), got {results_dir!r}")
    check_top_folder(results_dir)
    return str(Path(results_dir).expanduser())


def check_top_folder(path: str) -> None:
    """A results folder may not exist yet, but '/Desktop/x' (meant: ~/Desktop/x)
    would try to create a folder at the disk root: refuse it with the likely path."""
    if hint := scanners.home_hint(path):
        raise ToolError(f"{path} isn't under an existing top-level folder.{hint} Use the full path.")


def require_folder(path: str) -> str:
    """The folder to audit must exist; suggest ~/... when '/Dev/x' was typed."""
    try:
        return str(scanners.resolve_root(path))
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def export_findings(
    path: str,
    findings: list[ConfirmedFinding],
    ticketing: Literal["none", "jira", "linear", "asana", "monday"] = "none",
    output_dir: str | None = None,
    kind: Literal["security-findings", "readiness-gaps", "control-failures"] = "security-findings",
) -> ExportResult:
    """Write CONFIRMED findings (after triage, not raw scanner leads) or
    SOC 2 / ISO 27001 readiness gaps to the results folder: always
    `<kind>.csv`, plus an import file for the user's ticketing system (jira,
    linear, asana or monday) if given. Use kind="readiness-gaps" for gaps from
    the readiness assessment (file="organization", line=null), and
    kind="control-failures" for the `findings` from collect_github_evidence.

    `path` is the audited folder. `output_dir` is where results go: the
    user's chosen folder, or omit it for `<path>/audit-results`. The folder is
    created if missing. Keep each finding's `id` from run_all_scans so re-runs
    don't create duplicate tickets. Each call also saves a snapshot in
    <output_dir>/history/ for compare_runs. Returns the results folder (write
    the report there too), the files written, every finding's final ID, and a
    one-line comparison with the previous export of the same kind."""
    path = require_folder(path)
    if output_dir:
        check_top_folder(output_dir)
    out = Path(output_dir).expanduser() if output_dir else Path(path).expanduser() / DEFAULT_RESULTS_DIR
    if not out.is_absolute():  # a relative choice means "inside the audited folder"
        out = Path(path).expanduser() / out
    out = out.resolve()
    if out.exists() and not out.is_dir():
        # ToolError = an expected problem: a clean message for Claude, no crash log.
        raise ToolError(f"Results location exists and is not a folder: {out}")
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ToolError(f"Can't create results folder {out}: {exc.strerror}") from exc

    rows, seen = [], {}
    for f in findings:
        row = dict(f)
        if not row.get("id"):
            # Manual finding or readiness gap: the source (e.g. "questionnaire E2")
            # is stable across runs and tells similar gaps apart.
            base = scanners.fingerprint(row["issue_type"], row["file"], row.get("source") or "manual",
                                        row["evidence"])
            seen[base] = seen.get(base, 0) + 1
            row["id"] = base if seen[base] == 1 else f"{base}-{seen[base]}"
        rows.append(row)
    files = exporters.export(rows, str(out), ticketing, kind)
    run_history.save_snapshot(out, kind, rows)
    diff = run_history.compare(out, kind)
    return {"output_dir": str(out), "files": files,
            "ids": [{"title": r["title"], "id": r["id"]} for r in rows],
            "since_last_run": diff.get("summary") or diff["message"]}


@mcp.tool()
def detect_branding(url: str, results_dir: str) -> dict:
    """Find logo candidates and brand colors on the company's website.
    Downloads up to 4 logo candidates as PNG files into
    <results_dir>/branding/candidates/ and returns them with their source,
    size, colors and warnings, plus detected brand colors. Nothing is applied:
    look at the candidate files, show them to the user, and call
    save_branding with what they confirm. SVG logos are skipped (Word can't
    embed them reliably). Only images and colors are returned, never page
    text."""
    try:
        return branding.detect(url, require_absolute(results_dir))
    except branding.BrandingError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def save_branding(
    results_dir: str,
    logo_path: str | None = None,
    primary_color: str | None = None,
    secondary_color: str | None = None,
    font: str | None = None,
    footer_text: str | None = None,
) -> dict:
    """Save the user's CONFIRMED branding for all generated documents:
    a logo file (PNG/JPG, e.g. a candidate from detect_branding or the user's
    own file), hex colors, font (default Calibri) and footer text (may use
    {company}, {classification}, {title}, {version}). A primary color too
    light to read on white is darkened automatically; the notes say so."""
    try:
        return branding.save(require_absolute(results_dir), logo_path, primary_color, secondary_color,
                             font, footer_text)
    except branding.BrandingError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def generate_document(
    results_dir: str,
    kind: Literal["policy", "plan", "register", "template"],
    filename: str,
    title: str,
    body_markdown: str,
    company: str,
    owner: str,
    approver: str,
    version: str = "1.0",
    effective_date: str | None = None,
    next_review: str | None = None,
    classification: str = "Internal",
    criteria: list[str] | None = None,
    legal_review: bool = False,
) -> str:
    """Create one branded Word document (policy, plan, register or template)
    in <results_dir>/policies/ (templates in <results_dir>/templates/), using
    the branding saved by save_branding (logo in every page header, colors,
    footer with page numbers). Adds the document-control table, approval
    block and version history automatically: don't write those in the body.
    body_markdown supports #/##/### headings, - bullets, 1. numbered lists,
    | tables |, **bold**, `code`, and [TO CONFIRM: ...] for anything the
    company must still decide (highlighted in yellow). Set legal_review=true
    for legal documents such as NDAs. Returns the file path."""
    try:
        return documents.build(require_absolute(results_dir), kind, filename, title, body_markdown, company, owner,
                               approver, version, effective_date, next_review, classification,
                               criteria, legal_review)
    except (ValueError, KeyError, branding.BrandingError) as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def check_setup() -> dict:
    """Check the outside tools this plugin uses BEFORE starting: uv,
    gitleaks, semgrep, osv-scanner, trivy and gh. Returns each tool's version
    or, if missing, the install command for this OS; whether gh is logged in
    with the scopes GitHub evidence needs (repo, read:org); which parts are
    ready (security_scan, github_evidence, readiness_and_documents); and
    next_steps to fix anything missing. Call it first in every audit."""
    return setup_check.check()


@mcp.tool()
def collect_github_evidence(
    path: str,
    results_dir: str,
    period_days: int = 90,
    sample_size: int = 25,
    repo: str | None = None,
) -> dict:
    """Collect SOC 2 / ISO 27001 evidence from GitHub for the repository of
    `path` (its git remote; or pass repo="owner/name"), read-only, using the
    user's gh login. Checks G1-G18: branch protection, required reviews, stale
    approvals, force push/deletion, CODEOWNERS, merged PRs approved by someone
    else (sample of `sample_size` over the last `period_days`), direct pushes,
    org 2FA, admins and collaborators, deploy keys, Dependabot, secret
    scanning, code scanning, Actions token permissions, rule bypasses and the
    bypass list, and commit authors who aren't collaborators. Never changes a
    setting.

    Writes <results_dir>/evidence/github/<date>/ (raw API responses,
    summary.md, pr-sample.csv, manifest.json with SHA-256 hashes) and appends
    to evidence/github/history.csv. Returns each check's status, the
    `findings` for failed checks plus access-review items (issue_type
    access-review; pass them all to export_findings with
    kind="control-failures"), solo_maintainer, the files and the limits to
    state in the report. results_dir must be absolute."""
    try:
        return github_evidence.collect(path, require_absolute(results_dir), period_days, sample_size, repo)
    except (github_evidence.GitHubError, ValueError) as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def compare_runs(
    results_dir: str,
    kind: Literal["security-findings", "readiness-gaps", "control-failures"] = "security-findings",
) -> dict:
    """Compare the latest export of `kind` with the previous one, using the
    snapshots export_findings saves in <results_dir>/history/. Returns new,
    fixed and still-open findings (with how many days each has been open) and
    a one-line summary such as "3 new, 5 fixed, 19 still open (2 open for more
    than 30 days)". Use it for the report's "Since last run" section."""
    try:
        return run_history.compare(require_absolute(results_dir), kind)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def collect_aws_evidence(
    results_dir: str,
    profile: str | None = None,
    regions: list[str] | None = None,
) -> dict:
    """Collect read-only SOC 2 / ISO 27001 evidence from AWS with the user's AWS
    CLI login. Checks A1-A17: root MFA and keys, MFA for console users,
    unused or old access keys, password policy, IAM admins (access review),
    unused users, CloudTrail in every region with log validation, GuardDuty,
    AWS Config, account-level S3 Block Public Access, public buckets, EBS
    default encryption, RDS encryption / public access / backups, security
    groups open to the internet on admin or database ports, AWS Backup plans.
    Only list/describe/get calls (plus generate-credential-report, which
    changes no setting). Writes <results_dir>/evidence/aws/<date>/ (raw
    responses, summary.md, SHA-256 manifest) and appends to history.csv.

    `profile`: an AWS CLI profile name from check_setup's aws.profiles (ask the
    user which one; None = default). `regions`: regions to check, ["all"] for
    every enabled region, or None for the profile's region. Returns each
    check's result and `findings` (control failures plus access-review items,
    stable IDs) to pass unchanged to export_findings(kind="control-failures")."""
    try:
        return aws_evidence.collect(require_absolute(results_dir), profile, regions)
    except (aws_evidence.AwsError, ValueError) as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def collect_gcp_evidence(results_dir: str, project: str | None = None) -> dict:
    """Collect read-only SOC 2 / ISO 27001 evidence from a Google Cloud project
    with the user's gcloud login. Checks GC1-GC17: personal Gmail accounts in
    IAM, owners and editors (access review), admin roles on service accounts,
    project-wide service account impersonation, old service account keys,
    unrestricted API keys, Data Access audit logs, log retention, alerts on IAM
    changes, public buckets, uniform bucket-level access, Cloud SQL public
    access / backups / SSL, firewall rules open to the internet on admin or
    database ports, the default network, VPC flow logs, VMs with the default
    service account or full API access, OS Login. Only list / describe /
    get-iam-policy commands, always with --quiet (gcloud never enables an API).
    Writes <results_dir>/evidence/gcp/<date>/ (raw responses, summary.md,
    SHA-256 manifest) and appends to history.csv.

    `project`: the project ID (ask the user; check_setup's gcp.default_project
    is gcloud's default; None = that default). Returns each check's result and
    `findings` (control failures plus an access-review item, stable IDs) to
    pass unchanged to export_findings(kind="control-failures")."""
    try:
        return gcp_evidence.collect(require_absolute(results_dir), project)
    except (gcp_evidence.GcpError, ValueError) as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def build_evidence_index(results_dir: str) -> dict:
    """Write evidence-index.md and evidence-index.csv in the results folder:
    the usual SOC 2 Type II evidence requests (26, with ISO 27001 controls),
    and for each one the files already in the folder that answer it (GitHub
    and AWS evidence, screenshots, PR sample, scan report, policies, templates),
    what is still open (failed checks, open findings, readiness gaps) and what
    the company must provide itself. Only reads the evidence; call it last,
    after everything else in the run has been saved. Returns the file paths,
    status counts and a one-line summary."""
    try:
        return evidence_index.build(require_absolute(results_dir))
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def capture_github_screenshots(
    results_dir: str,
    pr_numbers: list[int] | None = None,
    login_timeout_seconds: int = 300,
    pr_screenshots: int = 5,
) -> dict:
    """OPTIONAL extra for GitHub evidence: dated screenshots of the GitHub
    pages behind each check (rulesets / branch protection, CODEOWNERS,
    collaborators, code security, Actions permissions, org 2FA, and each
    sampled PR). Run collect_github_evidence first: the screenshots go into
    its latest evidence folder (screenshots/), with SHA-256 hashes added to
    manifest.json and links in summary.md.

    Opens a VISIBLE browser window: tell the user BEFORE calling that they
    must sign in to GitHub in it themselves (2FA included) within
    login_timeout_seconds; the tool never sees their password. Later runs
    reuse the login, stored in an owner-only folder outside the results
    (returned as login_session, with how to delete it). PR pages: pr_numbers,
    or else `pr_screenshots` (default 5, 0 for none) of the PRs sampled for
    G6, spread evenly; pr-sample.csv already proves every sampled PR. Pages
    that need admin access are skipped and listed. results_dir must be absolute."""
    if not 60 <= login_timeout_seconds <= 1800:
        raise ToolError("login_timeout_seconds must be between 60 and 1800")
    check_pr_screenshots(pr_screenshots)
    try:
        return screenshots.capture(require_absolute(results_dir), pr_numbers, login_timeout_seconds,
                                   pr_screenshots=pr_screenshots)
    except screenshots.ScreenshotError as exc:
        raise ToolError(str(exc)) from exc


def check_pr_screenshots(n: int) -> None:
    if not 0 <= n <= 100:
        raise ToolError("pr_screenshots must be between 0 and 100")


@mcp.tool()
def plan_github_screenshots(results_dir: str, pr_numbers: list[int] | None = None,
                            pr_screenshots: int = 5) -> dict:
    """For screenshots taken in the user's OWN Chrome with Claude in Chrome
    (instead of capture_github_screenshots' separate browser): returns the
    GitHub pages to capture, in order, each with a `name`, `check` and
    candidate `urls` (try them in order; CODEOWNERS has several). A page with
    `scroll_to` needs its own screenshot after scrolling to the first of those
    headings found on the page. The first page usually asks for 'Confirm
    access' (`may_ask_confirm_access`). `ready_check_js` returns "waiting"
    while GitHub needs the person (sign-in or Confirm access) and
    "ready <login>" after: tell the user once, then poll it every few seconds
    and continue by yourself. Never type a password or approve a prompt.
    Take every screenshot at full size (no `scale`): add_github_screenshots
    refuses images under `min_width` px. Run collect_github_evidence first.
    PR pages: pr_numbers, or else `pr_screenshots` (default 5, 0 for none) of
    the PRs sampled for G6, spread evenly. results_dir must be absolute."""
    check_pr_screenshots(pr_screenshots)
    try:
        return screenshots.plan(require_absolute(results_dir), pr_numbers, pr_screenshots)
    except screenshots.ScreenshotError as exc:
        raise ToolError(str(exc)) from exc


class ChromeShot(TypedDict):
    name: str                    # page name from plan_github_screenshots / plan_cloud_screenshots
    file: str                    # absolute path of the saved screenshot (PNG or JPEG)
    url: NotRequired[str]        # the URL actually captured (default: the page's first URL)
    captured_at: NotRequired[str]  # UTC, e.g. 2026-12-13T20:36:01Z (default: now)


class SkippedPage(TypedDict):
    name: str
    reason: str


@mcp.tool()
def add_github_screenshots(
    results_dir: str,
    github_user: str,
    shots: list[ChromeShot],
    skipped: list[SkippedPage] | None = None,
) -> dict:
    """Add screenshots taken with Claude in Chrome to the latest GitHub
    evidence folder, exactly like capture_github_screenshots does: copied as
    PNG into screenshots/, a date strip added below each page (time, user,
    URL, method), SHA-256 hashes in manifest.json and links in summary.md.
    `github_user` is the GitHub login shown as signed in on the pages.
    List pages you couldn't capture in `skipped` with the reason. Images
    narrower than 1000px are refused (nothing is saved): retake them without
    `scale`. results_dir must be absolute."""
    try:
        return screenshots.add_external(require_absolute(results_dir), github_user, list(shots), list(skipped or []))
    except screenshots.ScreenshotError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def plan_cloud_screenshots(results_dir: str, cloud: Literal["aws", "gcp"]) -> dict:
    """For dated screenshots of the AWS or Google Cloud CONSOLE pages behind
    each check, taken in the user's own Chrome with Claude in Chrome (they are
    already signed in there; never type a password or approve a prompt).
    Returns the pages to capture for the latest collect_aws_evidence /
    collect_gcp_evidence run, in order, each with a `name`, `check`, `urls`
    and what it `shows`; checks that were n/a in that run are left out.
    `ready_check_js` returns "waiting" while the console needs the person
    (sign-in, SSO, MFA) and "ready" after: tell the user once, poll it every
    few seconds and continue by yourself. Take every screenshot at full size
    (no `scale`): add_cloud_screenshots refuses images under `min_width` px.
    Only open and screenshot pages: never click a setting. results_dir must
    be absolute."""
    try:
        return cloud_screenshots.plan(require_absolute(results_dir), cloud)
    except cloud_screenshots.ScreenshotError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool()
def add_cloud_screenshots(
    results_dir: str,
    cloud: Literal["aws", "gcp"],
    signed_in_as: str,
    shots: list[ChromeShot],
    skipped: list[SkippedPage] | None = None,
) -> dict:
    """Add console screenshots taken with Claude in Chrome to the latest AWS or
    Google Cloud evidence folder: copied as PNG into screenshots/, a date
    strip added below each page (time, who is signed in, account or project,
    URL, method), SHA-256 hashes in manifest.json and links in summary.md.
    `signed_in_as`: the user or role the console shows as signed in. `shots`
    use the page names from plan_cloud_screenshots; each `url` must be a
    console page (AWS: *.console.aws.amazon.com; Google Cloud:
    console.cloud.google.com for the same project). List pages you couldn't
    capture in `skipped` with the reason. Images narrower than 1000px are
    refused (nothing is saved): retake them without `scale`. results_dir must
    be absolute."""
    try:
        return cloud_screenshots.add_external(require_absolute(results_dir), cloud, signed_in_as, list(shots),
                                              list(skipped or []))
    except cloud_screenshots.ScreenshotError as exc:
        raise ToolError(str(exc)) from exc


# @app.route("/x", methods=["POST"]) and Flask 2 shorthands: @app.post("/x"), @bp.get(...)
ROUTE_RE = re.compile(r"""@\w+\.(route|get|post|put|patch|delete)\(\s*["']([^"']+)["'](?:.*?methods\s*=\s*[\[(]([^\])]*)[\])])?""")


@mcp.tool()
def list_endpoints(path: str) -> list[dict]:
    """List every Flask HTTP endpoint (@app.route, @app.get/post/put/patch/
    delete, blueprints too) in a folder, with file, line, route and HTTP
    methods. Use during a security audit to check each endpoint for missing
    authentication. Only Flask is understood: for other frameworks, read the
    code. `methods=` split across several lines is reported as GET: check it.
    """
    try:
        root = scanners.resolve_root(path)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc

    endpoints = []
    for file in root.rglob("*.py"):
        if SKIP_DIRS & set(file.relative_to(root).parts):  # relative: the project may live under a .venv-named folder
            continue
        lines = file.read_text(errors="ignore").splitlines()
        for line_no, line in enumerate(lines, start=1):
            if match := ROUTE_RE.search(line):
                verb = match.group(1)
                methods = ([verb.upper()] if verb != "route" else
                           re.findall(r"[A-Z]+", match.group(3) or "") or ["GET"])
                endpoints.append({
                    "file": str(file.relative_to(root)),
                    "line": line_no,
                    "route": match.group(2),
                    "methods": methods,
                })
    return endpoints


# Run over stdio. Never print() to stdout here: it would corrupt the protocol.
if __name__ == "__main__":
    mcp.run()
