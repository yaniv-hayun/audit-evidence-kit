"""Dated screenshots of the AWS and Google Cloud console pages behind each check.

The CLI responses from collect_aws_evidence / collect_gcp_evidence stay the
main proof (exact and hash-verifiable). Screenshots are an extra that
auditors often ask for, taken by Claude in the user's own Chrome (Claude in
Chrome), where the user is already signed in to the console with their own
SSO / MFA. The plugin never signs in and never sees a password.

Same rules as the GitHub screenshots (screenshots.py):
- a date strip is added BELOW each screenshot, never over the page;
- every PNG's SHA-256 goes into the evidence folder's manifest.json, and
  summary.md links each check to its screenshot;
- images are only ever real captures, and must be console pages for the same
  account / project as the evidence run.
"""

import csv
import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from PIL import Image

import github_evidence
from screenshots import MIN_WIDTH, ScreenshotError, _check_sizes, add_date_strip, utc_now

SECTION = "## Screenshots"
METHOD = "Real browser capture with Claude in Chrome, in the user's own Chrome."
EVIDENCE_STATUSES = {"pass", "fail", "warn", "info"}   # n/a and "not available" pages show nothing useful
LABEL = {"aws": "AWS", "gcp": "Google Cloud"}

# Run in a console page by Claude in Chrome: "waiting" while the person still has to
# sign in (or pass MFA / SSO), "ready" once the console itself is showing.
READY_CHECK_JS = {
    "aws": ("(() => { const h = location.hostname; const blocked = h.startsWith('signin.') || "
            "h.endsWith('.signin.aws') || h.includes('awsapps.com') || /\\/(signin|oauth|mfa)/.test(location.pathname); "
            "return blocked || !h.endsWith('console.aws.amazon.com') ? 'waiting' : 'ready'; })()"),
    "gcp": ("(() => { const h = location.hostname; "
            "return h !== 'console.cloud.google.com' || /ServiceLogin|signin/.test(location.href) "
            "? 'waiting' : 'ready'; })()"),
}


def aws_pages(manifest: dict) -> list[dict]:
    region = (manifest.get("regions") or ["us-east-1"])[0]
    regional = f"https://{region}.console.aws.amazon.com"
    iam = "https://console.aws.amazon.com/iam/home"
    return [
        {"check": "A1", "name": "A1-iam-dashboard", "urls": [f"{iam}#/home"],
         "shows": "IAM dashboard: root MFA and security recommendations"},
        {"check": "A3", "name": "A3-iam-users", "urls": [f"{iam}#/users"],
         "shows": "IAM users with their MFA, password age and last activity columns"},
        {"check": "A5", "name": "A5-password-policy", "urls": [f"{iam}#/account_settings"],
         "shows": "IAM account settings: the password policy"},
        {"check": "A8", "name": "A8-cloudtrail-trails", "urls": [f"{regional}/cloudtrail/home?region={region}#/trails"],
         "shows": "CloudTrail trails: multi-region and logging status"},
        {"check": "A10", "name": "A10-guardduty", "urls": [f"{regional}/guardduty/home?region={region}#/summary"],
         "shows": f"GuardDuty summary in {region}"},
        {"check": "A11", "name": "A11-aws-config", "urls": [f"{regional}/config/home?region={region}#/dashboard"],
         "shows": f"AWS Config dashboard in {region}: recording status"},
        {"check": "A12", "name": "A12-s3-block-public-access",
         "urls": [f"https://s3.console.aws.amazon.com/s3/settings?region={region}"],
         "shows": "S3 Block Public Access settings for this account"},
        {"check": "A13", "name": "A13-s3-buckets", "urls": [f"https://s3.console.aws.amazon.com/s3/buckets?region={region}"],
         "shows": "S3 buckets and their access column"},
        {"check": "A14", "name": "A14-ebs-encryption", "urls": [f"{regional}/ec2/home?region={region}#Settings:"],
         "shows": f"EC2 settings in {region}: EBS encryption by default"},
        {"check": "A15", "name": "A15-rds-databases", "urls": [f"{regional}/rds/home?region={region}#databases:"],
         "shows": f"RDS databases in {region}"},
        {"check": "A16", "name": "A16-security-groups", "urls": [f"{regional}/ec2/home?region={region}#SecurityGroups:"],
         "shows": f"EC2 security groups in {region}"},
        {"check": "A17", "name": "A17-backup-plans", "urls": [f"{regional}/backup/home?region={region}#/backupplan"],
         "shows": f"AWS Backup plans in {region}"},
    ]


def gcp_pages(manifest: dict) -> list[dict]:
    p = manifest["project"]
    c = "https://console.cloud.google.com"
    return [
        {"check": "GC1", "name": "GC1-iam", "urls": [f"{c}/iam-admin/iam?project={p}"],
         "shows": "IAM: every member of the project and their roles"},
        {"check": "GC5", "name": "GC5-service-accounts", "urls": [f"{c}/iam-admin/serviceaccounts?project={p}"],
         "shows": "Service accounts"},
        {"check": "GC6", "name": "GC6-api-keys", "urls": [f"{c}/apis/credentials?project={p}"],
         "shows": "APIs & Services > Credentials: API keys and their restrictions"},
        {"check": "GC7", "name": "GC7-audit-logs", "urls": [f"{c}/iam-admin/audit?project={p}"],
         "shows": "IAM > Audit Logs: Data Access logs per service"},
        {"check": "GC8", "name": "GC8-log-router", "urls": [f"{c}/logs/router?project={p}"],
         "shows": "Logging > Log Router: sinks"},
        {"check": "GC8", "name": "GC8-log-storage", "urls": [f"{c}/logs/storage?project={p}"],
         "shows": "Logging > Log Storage: retention of each log bucket"},
        {"check": "GC9", "name": "GC9-alerting-policies", "urls": [f"{c}/monitoring/alerting/policies?project={p}"],
         "shows": "Monitoring > Alerting: alerting policies"},
        {"check": "GC10", "name": "GC10-buckets", "urls": [f"{c}/storage/browser?project={p}"],
         "shows": "Cloud Storage buckets: public access and access control columns"},
        {"check": "GC12", "name": "GC12-cloud-sql", "urls": [f"{c}/sql/instances?project={p}"],
         "shows": "Cloud SQL instances"},
        {"check": "GC13", "name": "GC13-firewall-rules", "urls": [f"{c}/networking/firewalls/list?project={p}"],
         "shows": "VPC firewall rules: source ranges and ports"},
        {"check": "GC14", "name": "GC14-networks", "urls": [f"{c}/networking/networks/list?project={p}"],
         "shows": "VPC networks"},
        {"check": "GC16", "name": "GC16-vm-instances", "urls": [f"{c}/compute/instances?project={p}"],
         "shows": "Compute Engine VM instances"},
        {"check": "GC17", "name": "GC17-metadata", "urls": [f"{c}/compute/metadata?project={p}"],
         "shows": "Compute Engine metadata: enable-oslogin"},
    ]


PAGES = {"aws": aws_pages, "gcp": gcp_pages}


# ---------------------------------------------------------------- evidence folder

def check_cloud(cloud: str) -> None:
    if cloud not in PAGES:
        raise ScreenshotError(f"cloud must be 'aws' or 'gcp', got {cloud!r}")


def latest_evidence(results_dir: str, cloud: str) -> tuple[Path, dict]:
    check_cloud(cloud)
    base = Path(results_dir).expanduser().resolve() / "evidence" / cloud
    found = []
    for m in base.glob("*/manifest.json"):
        try:
            found.append((json.loads(m.read_text()), m.parent))
        except (OSError, json.JSONDecodeError):
            continue
    if not found:
        tool = "collect_aws_evidence" if cloud == "aws" else "collect_gcp_evidence"
        raise ScreenshotError(f"No {LABEL[cloud]} evidence in {base}. Run {tool} first: screenshots are added to "
                              "its evidence folder.")
    manifest, folder = max(found, key=lambda x: x[0].get("collected_at", ""))
    return folder, manifest


def run_statuses(folder: Path, manifest: dict) -> dict[str, str]:
    """Each check's result in this evidence run, from history.csv."""
    try:
        with (folder.parent / "history.csv").open(newline="", encoding="utf-8") as fh:
            return {r["check"]: r["status"] for r in csv.DictReader(fh)
                    if r.get("collected_at") == manifest.get("collected_at")}
    except (OSError, KeyError, csv.Error):
        return {}


def build_pages(folder: Path, manifest: dict, cloud: str) -> list[dict]:
    statuses = run_statuses(folder, manifest)
    pages = PAGES[cloud](manifest)
    if not statuses:   # no history to go by: offer every page
        return pages
    return [p for p in pages if statuses.get(p["check"]) in EVIDENCE_STATUSES]


def scope(cloud: str, manifest: dict) -> str:
    if cloud == "aws":
        return f"AWS account {manifest.get('account', '?')} (region {', '.join(manifest.get('regions') or [])})"
    return f"Google Cloud project {manifest.get('project', '?')}"


def valid_url(cloud: str, url: str, manifest: dict) -> str | None:
    """None if fine, else why not."""
    u = urlparse(url)
    if u.scheme != "https":
        return "must be an https console URL"
    if cloud == "aws":
        if not (u.hostname or "").endswith("console.aws.amazon.com"):
            return "must be an AWS console page (*.console.aws.amazon.com)"
        return None
    if u.hostname != "console.cloud.google.com":
        return "must be a Google Cloud console page (console.cloud.google.com)"
    project = (parse_qs(u.query).get("project") or [""])[0]
    if project and project != manifest.get("project"):
        return f"shows project {project}, but the evidence run is for project {manifest.get('project')}"
    return None


# ---------------------------------------------------------------- tools

def plan(results_dir: str, cloud: str) -> dict:
    """The console pages to capture in the user's own Chrome, in order."""
    folder, manifest = latest_evidence(results_dir, cloud)
    pages = build_pages(folder, manifest, cloud)
    return {"cloud": cloud, "evidence_folder": str(folder), "scope": scope(cloud, manifest),
            "pages": pages, "ready_check_js": READY_CHECK_JS[cloud], "min_width": MIN_WIDTH}


def add_external(results_dir: str, cloud: str, signed_in_as: str, shots: list[dict],
                 skipped: list[dict] | None = None) -> dict:
    """Bring console screenshots taken in the user's own Chrome into the latest
    evidence folder: copied as PNG into screenshots/, a date strip below each
    page, SHA-256 in manifest.json, links in summary.md."""
    folder, manifest = latest_evidence(results_dir, cloud)
    pages = {p["name"]: p for p in PAGES[cloud](manifest)}
    if not signed_in_as.strip():
        raise ScreenshotError("signed_in_as is required: the user or role shown as signed in on the console.")
    for s in shots:   # check everything before writing anything, so a retake starts clean
        page = pages.get(s.get("name", ""))
        if not page:
            raise ScreenshotError(f"Unknown page '{s.get('name')}': use the names from plan_cloud_screenshots.")
        problem = valid_url(cloud, s.get("url") or page["urls"][0], manifest)
        if problem:
            raise ScreenshotError(f"{page['name']}: the URL {problem}. Nothing was saved.")
    _check_sizes(shots)
    out = folder / "screenshots"
    out.mkdir(exist_ok=True)
    captured = []
    for s in shots:
        page = pages[s["name"]]
        src = Path(s["file"]).expanduser()
        dest = out / f"{page['name']}.png"
        try:
            with Image.open(src) as img:
                img.load()
                img.convert("RGB").save(dest, "PNG")
        except (OSError, KeyError) as exc:
            raise ScreenshotError(f"{page['name']}: {src} is not a readable image ({exc})") from exc
        c = {"name": page["name"], "check": page["check"], "url": s.get("url") or page["urls"][0],
             "file": str(dest), "captured_at": s.get("captured_at") or utc_now()}
        add_date_strip(dest, [
            f"Captured {c['captured_at'].replace('T', ' ').replace('Z', ' UTC')}  ·  console signed in as: "
            f"{signed_in_as}  ·  {scope(cloud, manifest)}",
            f"URL: {c['url']}",
            f"{METHOD} SHA-256 in manifest.json.",
        ])
        captured.append(c)
    not_taken = [{"name": k["name"], "check": pages.get(k["name"], {}).get("check", "?"),
                  "urls": pages.get(k["name"], {}).get("urls", ["—"]), "reason": k.get("reason", "not captured")}
                 for k in (skipped or [])]
    update_summary(folder, signed_in_as, captured, not_taken)
    update_manifest(folder, manifest, signed_in_as, captured, not_taken)
    return {
        "cloud": cloud,
        "evidence_folder": str(folder),
        "signed_in_as": signed_in_as,
        "method": METHOD,
        "captured": [{"check": c["check"], "file": str(Path(c["file"]).relative_to(folder)), "url": c["url"],
                      "captured_at": c["captured_at"]} for c in captured],
        "skipped": [{"check": s["check"], "page": s["name"], "reason": s["reason"]} for s in not_taken],
    }


def update_summary(folder: Path, user: str, captured: list[dict], skipped: list[dict]) -> None:
    path = folder / "summary.md"
    text = path.read_text().split(f"\n{SECTION}")[0].rstrip("\n")
    lines = ["", "", SECTION, "",
             f"Real console pages, captured in a browser signed in as `{user}`; the date strip is below each page.",
             f"Method: {METHOD}",
             "", "| Check | Screenshot | Page | Captured (UTC) |", "|---|---|---|---|"]
    for c in captured:
        name = Path(c["file"]).name
        lines.append(f"| {c['check']} | [{name}](screenshots/{name}) | {c['url']} | {c['captured_at']} |")
    for s in skipped:
        lines.append(f"| {s['check']} | not captured: {s['reason']} | {s['urls'][0]} | — |")
    path.write_text(text + "\n".join(lines) + "\n")


def update_manifest(folder: Path, manifest: dict, user: str, captured: list[dict], skipped: list[dict]) -> None:
    files = sorted(p for p in folder.rglob("*") if p.is_file() and p.name != "manifest.json")
    manifest["files"] = [{"path": str(p.relative_to(folder)), "sha256": github_evidence.sha256(p),
                          "bytes": p.stat().st_size} for p in files]
    manifest["screenshots"] = {
        "signed_in_as": user,
        "pages": [{"check": c["check"], "file": f"screenshots/{Path(c['file']).name}", "url": c["url"],
                   "captured_at": c["captured_at"]} for c in captured],
        "not_captured": [{"check": s["check"], "urls": s["urls"], "reason": s["reason"]} for s in skipped],
        "method": METHOD,
        "note": "Real browser captures; the date strip is added below the page, never over it.",
    }
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2))
