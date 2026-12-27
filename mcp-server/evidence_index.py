"""Evidence index: one file that answers the auditor's request list.

An auditor sends a "PBC list" (provided by client): the evidence they want for
each SOC 2 criterion. This module reads everything the kit has already put in
a results folder and writes, for each typical request:

  - which files prove it (GitHub API evidence, screenshots, the PR sample,
    scan report, policies, templates), with relative paths;
  - what is still open (failed GitHub checks, open findings, readiness gaps);
  - what the company must still provide itself (records the kit can't see,
    such as signed acknowledgments or an identity-provider MFA report).

Writes <results_dir>/evidence-index.md (for people) and evidence-index.csv
(for a spreadsheet or the auditor's portal). Read-only on everything else:
it never changes the evidence it points to.
"""

import csv
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import run_history
from exporters import safe_cell


@dataclass(frozen=True)
class Request:
    id: str
    request: str
    soc2: tuple[str, ...]
    iso27001: tuple[str, ...]
    frequency: str
    checks: tuple[str, ...] = ()        # GitHub (G1...), AWS (A1...) and Google Cloud (GC1...) check IDs
    policies: tuple[str, ...] = ()      # substrings of policies/*.docx names
    templates: tuple[str, ...] = ()     # substrings of templates/*.docx names
    scan: tuple[str, ...] = ()          # issue types from security-findings.csv; "*" = all
    readiness_report: bool = False
    manual: str = ""                    # what the company must provide itself


# Typical SOC 2 Type II requests (see references/soc2-requirements.md, section 4).
REQUESTS: tuple[Request, ...] = (
    Request("R01", "Approved information security policies", ("CC1.1", "CC2.2", "CC5.3"), ("A.5.1",),
            "Yearly", policies=("information-security", "policy-index"),
            manual="Signed approval record (date, approver) and employee acknowledgments."),
    Request("R02", "Code of conduct, acknowledged by every employee", ("CC1.1", "CC1.5"), ("A.6.4",),
            "Yearly and at hire", policies=("code-of-conduct",), templates=("code-of-conduct",),
            manual="Signed acknowledgments for every employee in the period."),
    Request("R03", "Oversight of security (board or management review minutes)", ("CC1.2", "CC4.2"),
            ("A.5.4",), "Quarterly or yearly", templates=("management-review",),
            manual="Dated minutes of meetings where security and risk were discussed."),
    Request("R04", "Org chart and named security roles", ("CC1.3",), ("A.5.2",), "Yearly",
            policies=("information-security",), manual="Current org chart with security responsibilities."),
    Request("R05", "Security awareness training", ("CC1.4", "CC2.2"), ("A.6.3",), "Yearly and at hire",
            templates=("security-awareness",), manual="Training completion records for all staff."),
    Request("R06", "Risk assessment and risk register", ("CC3.1", "CC3.2", "CC3.3", "CC3.4"), ("A.5.7",),
            "Yearly", policies=("risk-assessment",), templates=("risk-register",),
            manual="This year's risk assessment and the filled-in risk register."),
    Request("R07", "Vulnerability scanning and follow-up of results", ("CC7.1",), ("A.8.8",), "Monthly",
            checks=("G11", "G13"), policies=("vulnerability",), scan=("*",),
            manual="Tickets showing high findings were fixed within the policy deadline."),
    Request("R08", "Penetration test and fixes", ("CC4.1", "CC7.1"), ("A.8.8",), "Yearly",
            manual="Penetration test report and the tickets for its findings."),
    Request("R09", "Access control policy (provisioning, least privilege, removal)",
            ("CC6.1", "CC6.2", "CC6.3"), ("A.5.15", "A.5.18"), "Yearly", checks=("A5", "GC3", "GC4", "GC16"),
            policies=("access-control",)),
    Request("R10", "User access reviews, including admins", ("CC6.2", "CC6.3"), ("A.5.18",), "Quarterly",
            checks=("G9", "G17", "G18", "A6", "A7", "GC1", "GC2"), templates=("access-review",),
            manual="Signed access review for every in-scope system (identity provider, cloud, GitHub)."),
    Request("R11", "MFA enforced on critical systems", ("CC6.1",), ("A.8.5",), "Continuous",
            checks=("G8", "A1", "A3", "GC17"),
            manual="Identity-provider MFA settings (screenshot or export; for Google Cloud, the Google Workspace or "
                   "Cloud Identity 2-step verification setting), and GitHub 2FA if G8 doesn't cover it."),
    Request("R12", "Secrets and credentials protected", ("CC6.1",), ("A.5.17", "A.8.24"), "Continuous",
            checks=("G10", "G12", "G14", "A2", "A4", "GC5", "GC6"), scan=("secret",)),
    Request("R13", "New hires: background check, signed policies, access approved", ("CC1.4", "CC6.2"),
            ("A.6.1", "A.6.2"), "Every hire", policies=("human-resources",),
            templates=("onboarding", "nda"),
            manual="List of hires in the period, and a completed checklist for each sampled hire."),
    Request("R14", "Leavers: access removed on time", ("CC6.2",), ("A.5.18", "A.6.5"), "Every leaver",
            templates=("offboarding",),
            manual="List of leavers in the period, and proof of access removal for each sampled leaver."),
    Request("R15", "Endpoint security (MDM, disk encryption, screen lock)", ("CC6.8",), ("A.8.1",),
            "Continuous", policies=("endpoint",), manual="MDM or device report for all laptops."),
    Request("R16", "Encryption at rest and in transit", ("CC6.1", "CC6.7"), ("A.8.24",), "Continuous",
            checks=("A14", "A15", "GC12"), policies=("encryption",),
            manual="Encryption settings for anything the cloud checks don't cover (other clouds, SaaS data stores)."),
    Request("R17", "Code changes need review: branch protection and rules", ("CC8.1",), ("A.8.32",),
            "Continuous", checks=("G1", "G2", "G3", "G4", "G5", "G16", "G17"),
            policies=("change-management", "secure-development"), templates=("change-review",)),
    Request("R18", "Production changes in the period: approved before release", ("CC8.1",), ("A.8.32",),
            "Every change", checks=("G6", "G7"),
            manual="Deployment records for the sampled changes, if deploys aren't tied to merges."),
    Request("R19", "Logging, monitoring and alerting", ("CC7.2",), ("A.8.15", "A.8.16"), "Continuous",
            checks=("A8", "A9", "A10", "A11", "GC7", "GC8", "GC9", "GC15"), policies=("logging",),
            manual="Who receives alerts (GuardDuty, Cloud Monitoring, application errors), and log retention settings."),
    Request("R20", "Incident response plan and incident records", ("CC7.3", "CC7.4", "CC7.5"),
            ("A.5.24", "A.5.25", "A.5.26"), "Every incident", policies=("incident",),
            templates=("incident-report",), manual="List of incidents in the period (or a signed 'none')."),
    Request("R21", "Business continuity, backups and a restore test", ("CC7.5", "A1.2", "A1.3"),
            ("A.5.30", "A.8.13"), "Yearly", checks=("A15", "A17", "GC12"), policies=("business-continuity", "backup"),
            templates=("restore-test",), manual="Backup job logs and this year's restore test result."),
    Request("R22", "Vendor management and review of vendors' SOC 2 reports", ("CC9.2",),
            ("A.5.19", "A.5.20", "A.5.22"), "Yearly", policies=("vendor",), templates=("vendor",),
            manual="Vendor list with risk tiers, and the SOC 2 reports you reviewed (cloud provider included)."),
    Request("R23", "Asset inventory and data classification", ("CC6.1", "CC6.5", "C1.1"),
            ("A.5.9", "A.5.12"), "Yearly", policies=("asset", "classification"),
            manual="Current asset inventory."),
    Request("R24", "Physical security", ("CC6.4",), ("A.7.1", "A.7.2"), "Yearly", policies=("physical",),
            manual="Office access controls, or a note that production is fully in the cloud provider."),
    Request("R25", "Controls are monitored and gaps tracked", ("CC4.1", "CC4.2"), ("A.5.35",), "Monthly",
            readiness_report=True,
            manual="Your own record of reviewing these results (e.g. monthly review notes)."),
    Request("R26", "Network and storage not exposed to the internet", ("CC6.6",), ("A.8.20", "A.8.3"),
            "Continuous", checks=("A12", "A13", "A16", "GC10", "GC11", "GC13", "GC14")),
)
# check-ID prefix -> evidence folder, label (in the order the index shows them)
SOURCES = {"G": ("github", "GitHub"), "A": ("aws", "AWS"), "GC": ("gcp", "Google Cloud")}


def source_of(cid: str) -> tuple[str, str]:
    """Longest matching prefix wins: GC12 is Google Cloud, not GitHub."""
    prefix = max((p for p in SOURCES if cid.startswith(p)), key=len)
    return SOURCES[prefix]

CHECK_WORDS = {"pass": "pass", "fail": "FAIL", "warn": "to review", "info": "info",
               "not_applicable": "n/a", "not_available": "not available",
               "not_configured": "not configured", "error": "error"}
DETAIL_CHARS = 160

COUNTS_AS_EVIDENCE = ("pass", "fail", "warn", "info")
STATUS_ORDER = ("Open items", "Collected", "Partly collected", "Not collected")


@dataclass
class Row:
    req: Request
    evidence: list[str] = field(default_factory=list)
    documents: list[str] = field(default_factory=list)
    open_items: list[str] = field(default_factory=list)   # failed checks, open findings
    gaps: list[str] = field(default_factory=list)         # related readiness gaps
    proven: bool = False      # real evidence found (n/a and "not available" results don't count)
    status: str = ""


# ---------------------------------------------------------------- reading the results folder

def latest_run(root: Path, source: str) -> dict | None:
    """Newest evidence/<source>/<date>/ with a manifest, plus its check results."""
    base = root / "evidence" / source
    runs = sorted(p for p in base.glob("*/manifest.json")) if base.is_dir() else []
    if not runs:
        return None
    manifest_path = runs[-1]
    try:
        manifest = json.loads(manifest_path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    folder = manifest_path.parent
    history = read_csv(base / "history.csv")
    collected = manifest.get("collected_at")
    checks = {r["check"]: r for r in history if r.get("collected_at") == collected}
    run_dates = sorted({r["collected_at"] for r in history if r.get("collected_at")})
    return {"folder": folder, "manifest": manifest, "checks": checks, "run_dates": run_dates, "source": source}


def read_csv(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    try:
        with path.open(newline="", encoding="utf-8-sig") as fh:
            return list(csv.DictReader(fh))
    except (OSError, csv.Error, UnicodeDecodeError):
        return []


def docx_files(root: Path, kind: str) -> list[Path]:
    folder = root / kind
    return sorted(folder.glob("*.docx")) if folder.is_dir() else []


def matching(files: list[Path], needles: tuple[str, ...]) -> list[Path]:
    return [f for f in files if any(n in f.stem.lower() for n in needles)]


def criteria(cell: str) -> set[str]:
    return {c.strip() for c in (cell or "").split(",") if c.strip()}


def rel(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


# ---------------------------------------------------------------- building the index

def short(text: str) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= DETAIL_CHARS else text[:DETAIL_CHARS].rstrip() + "…"


def check_evidence_for(row: Row, runs: dict[str, dict], root: Path) -> None:
    for cid in row.req.checks:
        source, label = source_of(cid)
        run = runs.get(source)
        if not run:
            continue
        folder, manifest = run["folder"], run["manifest"]
        files = [f["path"] for f in manifest.get("files", [])]
        shots = manifest.get("screenshots") or {}
        pages = shots.get("pages", []) if isinstance(shots, dict) else []
        result = run["checks"].get(cid)
        if result:
            status = result.get("status", "")
            row.evidence.append(f"{label} {cid} ({result.get('title', '')}): {CHECK_WORDS.get(status, status)}")
            row.proven |= status in COUNTS_AS_EVIDENCE
            if status == "fail":
                row.open_items.append(f"{label} {cid} failed: {short(result.get('detail', ''))}")
            elif status == "warn":
                row.open_items.append(f"{label} {cid} to review: {short(result.get('detail', ''))}")
        for p in files:
            if p.startswith(f"raw/{cid}-") or (cid == "G6" and p == "pr-sample.csv"):
                row.evidence.append(rel(root, folder / p))
        for page in pages:
            if page.get("check") == cid and page.get("file"):
                row.evidence.append(f"{rel(root, folder / page['file'])} (screenshot, {page.get('captured_at', '')})")


def build(results_dir: str, now: datetime | None = None) -> dict:
    root = Path(results_dir).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"Not a folder: {root}")
    now = now or datetime.now(timezone.utc)

    runs = {src: run for src, _ in SOURCES.values() if (run := latest_run(root, src))}
    policies, templates = docx_files(root, "policies"), docx_files(root, "templates")
    scan_rows = [r for r in read_csv(root / "security-findings.csv") if r.get("Status", "Open") == "Open"]
    gap_rows = [r for r in read_csv(root / "readiness-gaps.csv") if r.get("Status", "Open") == "Open"]
    scan_report = root / "security-audit-report.md"
    readiness_report = root / "readiness-report.md"

    rows = []
    for req in REQUESTS:
        row = Row(req)
        check_evidence_for(row, runs, root)
        if req.scan and scan_report.is_file():
            row.evidence.append(rel(root, scan_report))
            row.proven = True
        if req.scan:
            hits = [r for r in scan_rows
                    if "*" in req.scan or any(s in r.get("Issue Type", "") for s in req.scan)]
            if hits:
                row.evidence.append("security-findings.csv")
                row.open_items += [f"{r['Finding ID']} [{r.get('Severity', '')}] {r.get('Title', '')}"
                                   for r in hits]
        if req.readiness_report and readiness_report.is_file():
            row.evidence.append(rel(root, readiness_report))
            row.proven = True
        if req.readiness_report:
            for src, label in SOURCES.values():
                if src in runs:
                    row.evidence.append(f"evidence/{src}/history.csv ({len(runs[src]['run_dates'])} {label} run(s))")
        if req.readiness_report:
            for kind in run_history.KINDS:
                n = len(run_history.snapshots(root, kind))
                if n:
                    row.evidence.append(f"history/ ({n} saved {kind} run(s))")
        row.documents += [rel(root, p) for p in matching(policies, req.policies)]
        row.documents += [f"{rel(root, p)} (template: fill it in)" for p in matching(templates, req.templates)]
        row.gaps += [f"{r['Finding ID']} [{r.get('Severity', '')}] {r.get('Title', '')}"
                     for r in gap_rows if criteria(r.get("SOC 2", "")) & set(req.soc2)]

        if row.open_items or row.gaps:
            row.status = "Open items"
        elif (row.proven or row.documents) and not req.manual:
            row.status = "Collected"
        elif row.proven or row.documents:
            row.status = "Partly collected"
        else:
            row.status = "Not collected"
        rows.append(row)

    md_path, csv_path = root / "evidence-index.md", root / "evidence-index.csv"
    md_path.write_text(render_md(rows, runs, now))
    write_index_csv(csv_path, rows)
    counts = {s: sum(r.status == s for r in rows) for s in STATUS_ORDER}
    return {
        "files": [str(md_path), str(csv_path)],
        "requests": len(rows),
        "status_counts": counts,
        "github_runs": len(runs["github"]["run_dates"]) if "github" in runs else 0,
        "aws_runs": len(runs["aws"]["run_dates"]) if "aws" in runs else 0,
        "gcp_runs": len(runs["gcp"]["run_dates"]) if "gcp" in runs else 0,
        "summary": " · ".join(f"{n} {s.lower()}" for s, n in counts.items() if n),
    }


# ---------------------------------------------------------------- output

def cell(items: list[str]) -> str:
    return "<br>".join(i.replace("|", "\\|") for i in items) or "—"


def render_md(rows: list[Row], runs: dict[str, dict], now: datetime) -> str:
    counts = {s: sum(r.status == s for r in rows) for s in STATUS_ORDER}
    out = [
        "# Evidence Index",
        "",
        f"**Generated:** {now.strftime('%Y-%m-%d %H:%M UTC')} by audit-evidence-kit  ",
        "**What this is:** the usual SOC 2 Type II evidence requests, with the files in this folder "
        "that answer each one. Paths are relative to this folder. ISO 27001:2022 Annex A controls are "
        "listed for the same evidence.",
        "",
        "**Summary:** " + " · ".join(f"{n} {s.lower()}" for s, n in counts.items() if n),
    ]
    for src, label in SOURCES.values():
        run = runs.get(src)
        if not run:
            out.append(f"**{label} evidence:** not collected yet. Run the {label} evidence part of the audit.  ")
            continue
        dates = run["run_dates"] or [run["manifest"].get("collected_at", "")]
        m = run["manifest"]
        what = m.get("repository") or (f"project {m['project']}" if m.get("project") else f"account {m.get('account', '')}")
        span = f"from {dates[0][:10]} to {dates[-1][:10]}" if len(dates) > 1 else f"on {dates[0][:10]}"
        out.append(f"**{label} evidence:** {what}, {len(dates)} run(s) {span}. "
                   "Type II needs runs across the whole audit period: run it monthly.  ")
    out += [
        "",
        "Status: **Open items** = something failed or is still open; **Collected** = the files below "
        "answer the request; **Partly collected** = files exist, but the records under \"You provide\" "
        "must come from you; **Not collected** = nothing in this folder yet: provide it yourself.",
        "",
        "| # | Request | SOC 2 | ISO 27001 | How often | Status |",
        "|---|---|---|---|---|---|",
    ]
    out += [f"| {r.req.id} | {r.req.request} | {', '.join(r.req.soc2)} | {', '.join(r.req.iso27001)} "
            f"| {r.req.frequency} | {r.status} |" for r in rows]
    out += ["", "## Details", ""]
    for r in rows:
        out += [f"### {r.req.id}. {r.req.request}",
                f"SOC 2 {', '.join(r.req.soc2)} · ISO 27001 {', '.join(r.req.iso27001)} · "
                f"{r.req.frequency} · **{r.status}**", ""]
        if r.evidence:
            out += ["**Evidence:**"] + [f"- {e}" for e in r.evidence] + [""]
        if r.documents:
            out += ["**Documents:**"] + [f"- {d}" for d in r.documents] + [""]
        if r.open_items:
            out += ["**Open (failed checks and findings):**"] + [f"- {o}" for o in r.open_items] + [""]
        if r.gaps:
            out += ["**Related readiness gaps:**"] + [f"- {g}" for g in r.gaps] + [""]
        if r.req.manual:
            out += [f"**You provide:** {r.req.manual}", ""]
    return "\n".join(out)


def write_index_csv(path: Path, rows: list[Row]) -> None:
    header = ["Request ID", "Request", "SOC 2", "ISO 27001", "How Often", "Status",
              "Evidence", "Documents", "Open Items", "Readiness Gaps", "You Provide"]
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for r in rows:
            w.writerow([safe_cell(v) for v in (
                r.req.id, r.req.request, ", ".join(r.req.soc2), ", ".join(r.req.iso27001),
                r.req.frequency, r.status, "\n".join(r.evidence), "\n".join(r.documents),
                "\n".join(r.open_items), "\n".join(r.gaps), r.req.manual)])
