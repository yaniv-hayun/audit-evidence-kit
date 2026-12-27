"""Collect SOC 2 / ISO 27001 evidence from a Google Cloud project, read-only.

Uses the user's own gcloud login. Only `list`, `describe` and `get-iam-policy`
commands are allowed: Api refuses anything else. Every command runs with
--quiet, so gcloud never answers "yes" to a prompt (for example, it will not
enable an API that is off). Every response is saved under raw/ so an auditor
can re-check each result. None of these commands return secrets (no key
material, no secret values).

Layout written by `write_evidence` (same as the GitHub and AWS evidence):

    <results_dir>/evidence/gcp/<YYYY-MM-DD>/
        raw/*.json        one file per gcloud response
        summary.md        each check: result, details, evidence files, controls
        manifest.json     SHA-256 of every file, collected_at, gcloud account, commands
    <results_dir>/evidence/gcp/history.csv   one row per run per check

No MCP code lives here, so it can be tested with a fake API (see tests).
"""

import csv
import json
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import scanners
from aws_evidence import RISKY_PORTS, listing, now_iso, parse_time, safe_name
from github_evidence import (ERROR, FAIL, INFO, NOT_APPLICABLE, NOT_AVAILABLE, PASS, STATUS_LABEL, WARN,
                             CheckDef, md_escape, sha256)

FINDING_STATUSES = {FAIL}
KEY_ROTATION_DAYS = 90       # CIS Google Cloud 1.7
LOG_RETENTION_DAYS = 365
MAX_ITEMS = 200              # service accounts / buckets looked at one by one
WORLD = ("0.0.0.0/0", "::/0")
PRIMITIVE_ADMIN = ("roles/owner", "roles/editor")
IMPERSONATION = ("roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator")
FULL_ACCESS_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
ROLES_HINT = ("Ask for the Security Reviewer (roles/iam.securityReviewer) and Viewer (roles/viewer) roles on "
              "the project: together they cover everything the plugin reads.")

CHECKS: dict[str, CheckDef] = {
    "GC1": CheckDef("No personal Gmail accounts have access", "medium", ("CC6.1", "CC6.2"), ("A.5.16", "A.5.18"),
                    "Replace the listed @gmail.com members with company (Google Workspace or Cloud Identity) "
                    "accounts, so access ends when someone leaves."),
    "GC2": CheckDef("Owners and editors listed", "low", ("CC6.2", "CC6.3"), ("A.5.15", "A.8.2"),
                    "Review this list in the quarterly access review; give people narrower predefined roles "
                    "instead of Owner or Editor."),
    "GC3": CheckDef("Service accounts have no admin roles", "high", ("CC6.1", "CC6.3"), ("A.8.2",),
                    "Replace Owner, Editor and *Admin roles on the listed service accounts with the narrow roles "
                    "each one needs (IAM > Recommendations helps)."),
    "GC4": CheckDef("No one can impersonate every service account", "medium", ("CC6.1", "CC6.3"),
                    ("A.8.2", "A.5.15"),
                    "Remove Service Account User / Token Creator from the project's IAM policy and grant it on "
                    "the specific service accounts people need instead."),
    "GC5": CheckDef("Service account keys are rotated", "medium", ("CC6.1",), ("A.5.17",),
                    f"Delete user-managed keys older than {KEY_ROTATION_DAYS} days (better: use Workload Identity "
                    "Federation or attached service accounts instead of keys)."),
    "GC6": CheckDef("API keys are restricted", "medium", ("CC6.1",), ("A.5.17",),
                    "APIs & Services > Credentials: restrict each listed key to the APIs it calls and to its "
                    "websites, IP addresses or apps; delete keys nobody uses."),
    "GC7": CheckDef("Data Access audit logs on", "medium", ("CC7.2",), ("A.8.15",),
                    "IAM > Audit Logs: turn on Admin Read, Data Read and Data Write for all services "
                    "(Admin Activity logs are always on)."),
    "GC8": CheckDef(f"Logs kept for at least {LOG_RETENTION_DAYS} days", "medium", ("CC7.2",), ("A.8.15",),
                    f"Logging > Log Router: export all logs to a Cloud Storage bucket or BigQuery, or set the "
                    f"_Default log bucket's retention to {LOG_RETENTION_DAYS} days."),
    "GC9": CheckDef("Alerts on IAM permission changes", "medium", ("CC7.2",), ("A.8.16",),
                    "Create a log-based metric for protoPayload.methodName=\"SetIamPolicy\" and an alerting policy "
                    "on it that notifies someone who reads it."),
    "GC10": CheckDef("No public Cloud Storage buckets", "high", ("CC6.1", "CC6.6"), ("A.8.3",),
                     "Remove allUsers and allAuthenticatedUsers from the listed buckets and turn on public access "
                     "prevention (serve public files through a CDN instead)."),
    "GC11": CheckDef("Uniform bucket-level access on", "low", ("CC6.1",), ("A.8.3",),
                     "Turn on uniform bucket-level access for the listed buckets, so only IAM (not object ACLs) "
                     "decides who can read them."),
    "GC12": CheckDef("Cloud SQL private, backed up and encrypted in transit", "high", ("CC6.1", "CC6.7", "A1.2"),
                     ("A.8.24", "A.8.13", "A.8.20"),
                     "For each listed instance: remove 0.0.0.0/0 from authorized networks (use private IP or the "
                     "Cloud SQL Auth Proxy), turn on automated backups, and require SSL/TLS connections."),
    "GC13": CheckDef("No admin or database ports open to the internet", "high", ("CC6.6",), ("A.8.20",),
                     "Remove 0.0.0.0/0 and ::/0 from the listed firewall rules; use IAP TCP forwarding, a VPN or "
                     "an IP allow list instead."),
    "GC14": CheckDef("Default network removed", "low", ("CC6.6",), ("A.8.20",),
                     "Move workloads to a custom VPC with only the rules you need, then delete the 'default' "
                     "network (it comes with wide-open firewall rules)."),
    "GC15": CheckDef("VPC flow logs on", "low", ("CC7.2",), ("A.8.16",),
                     "Turn on flow logs for the listed subnets (VPC network > subnet > Edit > Flow logs: On)."),
    "GC16": CheckDef("VMs don't use the default service account with full access", "medium", ("CC6.1", "CC6.3"),
                     ("A.8.2",),
                     "Give each listed VM its own service account with only the roles it needs, and the default "
                     "access scopes instead of 'Allow full access to all Cloud APIs'."),
    "GC17": CheckDef("OS Login on for VMs", "low", ("CC6.1",), ("A.8.5", "A.5.17"),
                     "Compute Engine > Metadata: add enable-oslogin = TRUE, so SSH access follows IAM (and "
                     "2-step verification) instead of keys in metadata."),
}

REVIEW_ITEMS = {
    "GC2-owners": ("GC2: Confirm who needs Owner or Editor on the GCP project", ("CC6.2", "CC6.3"),
                   ("A.8.2", "A.5.18"), CHECKS["GC2"].fix),
}

READ_VERBS = {"list", "describe", "get-iam-policy"}
WORD = re.compile(r"^[a-z0-9-]+$")


# ---------------------------------------------------------------- gcloud access

class GcpError(RuntimeError):
    pass


@dataclass
class Response:
    status: int          # 200; 403 no permission; 404; 412 API not enabled; 400 other
    body: object
    code: str = ""


@dataclass
class Api:
    """Read-only wrapper around `gcloud`. Records every command and keeps each
    response so it can be written to raw/ as evidence."""
    project: str = ""
    raw: dict[str, dict] = field(default_factory=dict)
    calls: list[dict] = field(default_factory=list)

    def _run(self, cmd: list[str]) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)
        except FileNotFoundError as exc:
            raise GcpError("gcloud is not installed. Install it with: brew install --cask google-cloud-sdk") from exc
        except subprocess.TimeoutExpired as exc:
            raise GcpError(f"gcloud {' '.join(cmd[1:4])} timed out") from exc
        return proc.returncode, proc.stdout, proc.stderr

    def call(self, group: tuple[str, ...], verb: str, args: tuple[str, ...] = (), name: str | None = None,
             project: bool = True) -> Response:
        if verb not in READ_VERBS or not all(WORD.match(g) for g in group):
            raise GcpError(f"Refusing a non-read-only gcloud command: {' '.join(group)} {verb}")
        cmd = ["gcloud", *group, verb, *args, "--format=json", "--quiet"]
        if project and self.project:
            cmd += ["--project", self.project]
        rc, out, err = self._run(cmd)
        resp = parse_cli(rc, out, err)
        at = now_iso()
        command = f"gcloud {' '.join(group)} {verb} {' '.join(args)}".strip()
        self.calls.append({"command": command, "status": resp.status,
                           **({"error": resp.code} if resp.code else {}), "at": at})
        if name:
            self.raw[name] = {"command": command, "project": self.project, "status": resp.status,
                              "collected_at": at, "body": resp.body}
        return resp


AUTH_PROBLEMS = ("do not currently have an active account", "reauthentication", "problem refreshing",
                 "invalid_grant", "please run:\n\n  $ gcloud auth login", "gcloud auth login")


def parse_cli(rc: int, out: str, err: str) -> Response:
    if rc == 0:
        try:
            return Response(200, json.loads(out) if out.strip() else [])
        except json.JSONDecodeError:
            return Response(200, out)
    text = (err or out).strip()
    lowered = text.lower()
    if any(p in lowered for p in AUTH_PROBLEMS):
        raise GcpError("gcloud is not signed in, or the login has expired. Run: gcloud auth login")
    if "service_disabled" in lowered or "has not been used in project" in lowered or "not enabled" in lowered \
            or "is disabled" in lowered:
        return Response(412, {"error": "SERVICE_DISABLED", "message": text[:300]}, "SERVICE_DISABLED")
    if "permission_denied" in lowered or "permission denied" in lowered or re.search(r"\b403\b", lowered) \
            or "does not have" in lowered and "permission" in lowered:
        return Response(403, {"error": "PERMISSION_DENIED", "message": text[:300]}, "PERMISSION_DENIED")
    if "not_found" in lowered or re.search(r"\b404\b", lowered) or "not found" in lowered:
        return Response(404, {"error": "NOT_FOUND", "message": text[:300]}, "NOT_FOUND")
    return Response(400, {"error": "ERROR", "message": text[:300]}, "ERROR")


def google_managed(member: str) -> bool:
    """Service agents Google creates and manages itself (CIS leaves them out)."""
    email = member.split(":", 1)[-1]
    return email.startswith("service-") or "@cloudservices.gserviceaccount.com" in email \
        or "@gcp-sa-" in email or email.endswith(".google.com")


def is_admin_role(role: str) -> bool:
    return role in PRIMITIVE_ADMIN or role.lower().endswith("admin")


def short_name(value: str) -> str:
    """Last part of a resource URL: .../zones/us-central1-a -> us-central1-a."""
    return (value or "").rstrip("/").split("/")[-1]


# ---------------------------------------------------------------- the collector

@dataclass
class Check:
    id: str
    status: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    data: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        d = CHECKS[self.id]
        return {"id": self.id, "title": d.title, "status": self.status, "detail": self.detail,
                "evidence": self.evidence, "soc2": list(d.soc2), "iso27001": list(d.iso27001),
                **({"data": self.data} if self.data else {})}


class Collector:
    def __init__(self, api: Api, now: datetime | None = None):
        self.api = api
        self.now = now or datetime.now(timezone.utc)
        self.checks: list[Check] = []
        self.notes: list[str] = []
        self.account = ""
        self.policy: dict | None = None

    def add(self, cid: str, status: str, detail: str, evidence: list[str], **data) -> None:
        self.checks.append(Check(cid, status, detail, evidence, data))

    def unavailable(self, cid: str, resp: Response, evidence: list[str], service: str = "",
                    disabled_status: str = NOT_APPLICABLE) -> None:
        if resp.status == 403:
            self.add(cid, NOT_AVAILABLE, f"No permission to read this. {ROLES_HINT}", evidence)
        elif resp.status == 412:
            if disabled_status == NOT_APPLICABLE:
                self.add(cid, NOT_APPLICABLE, f"The {service} API isn't enabled in this project, so there is "
                         "nothing to check.", evidence)
            else:
                self.add(cid, disabled_status, f"The {service} API isn't enabled, so this couldn't be read.", evidence)
        else:
            self.add(cid, ERROR, f"gcloud returned {resp.code or resp.status}.", evidence)

    # ------------------------------------------------ run
    def run(self) -> None:
        who = self.api.call(("auth",), "list", ("--filter=status:ACTIVE",), project=False)
        active = [a.get("account", "") for a in who.body] if who.status == 200 and isinstance(who.body, list) else []
        if not active:
            raise GcpError("gcloud has no active account. Run: gcloud auth login")
        self.account = active[0]
        proj = self.api.call(("projects",), "describe", (self.api.project,), name="project", project=False)
        if proj.status != 200:
            raise GcpError(f"Can't open project {self.api.project} ({proj.code}). Check the project ID and that "
                           "this gcloud account has access to it.")
        for step in (self.iam_policy, self.service_account_keys, self.api_keys, self.log_retention,
                     self.iam_alerts, self.buckets, self.cloud_sql, self.firewall, self.networks, self.subnets,
                     self.instances, self.os_login):
            try:
                step()
            except GcpError:
                raise
            except Exception as exc:  # one broken check must not stop the evidence run
                self.notes.append(f"{step.__name__} failed unexpectedly: {exc}")
        order = {cid: i for i, cid in enumerate(CHECKS)}
        self.checks.sort(key=lambda c: order[c.id])

    # ------------------------------------------------ IAM (one policy read covers GC1-GC4 and GC7)
    def iam_policy(self) -> None:
        resp = self.api.call(("projects",), "get-iam-policy", (self.api.project,), name="GC1-iam-policy",
                             project=False)
        ev = ["GC1-iam-policy.json"]
        if resp.status != 200:
            for cid in ("GC1", "GC2", "GC3", "GC4", "GC7"):
                self.unavailable(cid, resp, ev)
            return
        self.policy = resp.body or {}
        bindings = self.policy.get("bindings", [])

        gmail = sorted({m.split(":", 1)[1] for b in bindings for m in b.get("members", [])
                        if m.startswith("user:") and m.lower().endswith("@gmail.com")})
        self.add("GC1", FAIL if gmail else PASS,
                 f"Personal accounts with access: {listing(gmail)}." if gmail
                 else "No @gmail.com account has a role on the project.", ev, gmail=gmail)

        owners = sorted({m for b in bindings if b.get("role") == "roles/owner" for m in b.get("members", [])
                         if not google_managed(m)})
        editors = sorted({m for b in bindings if b.get("role") == "roles/editor" for m in b.get("members", [])
                          if not google_managed(m)})
        self.add("GC2", INFO, f"Owners: {', '.join(owners) or 'none'}. Editors: {', '.join(editors) or 'none'}. "
                 "Roles inherited from the folder or organization are not listed.", ev, owners=owners, editors=editors)

        admin_sa = sorted({f"{m.split(':', 1)[1]} ({b['role']})" for b in bindings for m in b.get("members", [])
                           if m.startswith("serviceAccount:") and not google_managed(m) and is_admin_role(b.get("role", ""))})
        self.add("GC3", FAIL if admin_sa else PASS,
                 f"Service accounts with admin roles: {listing(admin_sa)}." if admin_sa
                 else "No service account has Owner, Editor or an admin role on the project.", ev)

        imperson = sorted({f"{m} ({b['role'].split('/')[-1]})" for b in bindings if b.get("role") in IMPERSONATION
                           for m in b.get("members", []) if not m.startswith("serviceAccount:")})
        self.add("GC4", FAIL if imperson else PASS,
                 f"Can act as every service account in the project: {listing(imperson)}." if imperson
                 else "No user or group has Service Account User or Token Creator on the whole project.", ev)

        configs = {c.get("service"): {lc.get("logType") for lc in c.get("auditLogConfigs", [])}
                   for c in self.policy.get("auditConfigs", [])}
        all_types = configs.get("allServices", set())
        missing = [t for t in ("ADMIN_READ", "DATA_READ", "DATA_WRITE") if t not in all_types]
        covered = sorted(s for s in configs if s != "allServices")
        self.add("GC7", FAIL if missing else PASS,
                 f"Data Access logs for all services are missing: {', '.join(missing)}."
                 + (f" Turned on for some services only: {', '.join(covered)}." if covered else "")
                 if missing else "Admin Read, Data Read and Data Write logs are on for all services.", ev)

    # ------------------------------------------------ credentials
    def service_account_keys(self) -> None:
        resp = self.api.call(("iam", "service-accounts"), "list", name="GC5-service-accounts")
        ev = ["GC5-service-accounts.json"]
        if resp.status != 200:
            self.unavailable("GC5", resp, ev, "IAM")
            return
        accounts = [a["email"] for a in resp.body or [] if a.get("email")]
        if len(accounts) > MAX_ITEMS:
            self.notes.append(f"GC5: {len(accounts)} service accounts; keys checked for the first {MAX_ITEMS}.")
        old, total, unread = [], 0, []
        for email in accounts[:MAX_ITEMS]:
            keys = self.api.call(("iam", "service-accounts", "keys"), "list",
                                 (f"--iam-account={email}", "--managed-by=user"), name=f"GC5-keys-{email}")
            if keys.status != 200:
                unread.append(email)
                continue
            for k in keys.body or []:
                if k.get("disabled"):
                    continue
                total += 1
                created = parse_time(k.get("validAfterTime"))
                age = (self.now - created).days if created else None
                if age is not None and age > KEY_ROTATION_DAYS:
                    old.append(f"{email} key {short_name(k.get('name', ''))[:8]} ({age} days old)")
        if unread:
            self.notes.append(f"GC5: couldn't list keys for {len(unread)} service account(s): {listing(unread)}.")
        self.add("GC5", FAIL if old else PASS,
                 f"{len(old)} user-managed key(s) older than {KEY_ROTATION_DAYS} days: {listing(old)}." if old
                 else (f"{total} user-managed key(s), none older than {KEY_ROTATION_DAYS} days." if total
                       else "No user-managed service account keys."), ev, old_keys=old)

    def api_keys(self) -> None:
        resp = self.api.call(("services", "api-keys"), "list", name="GC6-api-keys")
        ev = ["GC6-api-keys.json"]
        if resp.status != 200:
            self.unavailable("GC6", resp, ev, "API Keys", disabled_status=NOT_AVAILABLE)
            return
        keys = resp.body or []
        if not keys:
            self.add("GC6", PASS, "No API keys in the project.", ev)
            return
        loose = []
        for k in keys:
            r = k.get("restrictions") or {}
            app = any(r.get(x) for x in ("browserKeyRestrictions", "serverKeyRestrictions",
                                          "androidKeyRestrictions", "iosKeyRestrictions"))
            apis = bool(r.get("apiTargets"))
            if not (app and apis):
                what = "no restrictions" if not (app or apis) else "no API restriction" if app \
                    else "no website/IP/app restriction"
                loose.append(f"{k.get('displayName') or short_name(k.get('name', ''))} ({what})")
        self.add("GC6", FAIL if loose else PASS,
                 f"{len(loose)} of {len(keys)} API key(s) not fully restricted: {listing(loose)}." if loose
                 else f"All {len(keys)} API key(s) are restricted to APIs and to websites, IPs or apps.", ev)

    # ------------------------------------------------ logging and monitoring
    def log_retention(self) -> None:
        sinks = self.api.call(("logging", "sinks"), "list", name="GC8-log-sinks")
        buckets = self.api.call(("logging", "buckets"), "list", ("--location=global",), name="GC8-log-buckets")
        ev = ["GC8-log-sinks.json", "GC8-log-buckets.json"]
        if sinks.status != 200 and buckets.status != 200:
            self.unavailable("GC8", sinks, ev, "Cloud Logging")
            return
        export_all = [s.get("name", "") for s in (sinks.body or []) if sinks.status == 200
                      and not (s.get("filter") or "").strip() and not s.get("disabled")
                      and not s.get("name", "").startswith("_")]
        long_kept = [f"{short_name(b.get('name', ''))} ({b.get('retentionDays')} days)" for b in (buckets.body or [])
                     if buckets.status == 200 and (b.get("retentionDays") or 0) >= LOG_RETENTION_DAYS]
        default = next((b for b in (buckets.body or []) if buckets.status == 200
                        and short_name(b.get("name", "")) == "_Default"), None)
        if export_all or long_kept:
            parts = ([f"all logs exported by sink(s) {', '.join(export_all)}"] if export_all else []) + \
                    ([f"log bucket(s) keeping {LOG_RETENTION_DAYS}+ days: {', '.join(long_kept)}"] if long_kept else [])
            text = "; ".join(parts)
            self.add("GC8", PASS, text[0].upper() + text[1:] + ".", ev)
        else:
            days = (default or {}).get("retentionDays", 30)
            self.add("GC8", FAIL, f"No sink exports all logs, and the _Default log bucket keeps logs for {days} "
                     f"days (needs {LOG_RETENTION_DAYS}).", ev)

    def iam_alerts(self) -> None:
        metrics = self.api.call(("logging", "metrics"), "list", name="GC9-log-metrics")
        policies = self.api.call(("monitoring", "policies"), "list", name="GC9-alert-policies")
        ev = ["GC9-log-metrics.json", "GC9-alert-policies.json"]
        if policies.status != 200:
            self.unavailable("GC9", policies, ev, "Cloud Monitoring", disabled_status=FAIL)
            if self.checks[-1].status == FAIL:
                self.checks[-1].detail = "Cloud Monitoring isn't enabled, so no alert can fire on IAM changes."
            return
        iam_metrics = {m.get("name", "") for m in (metrics.body or []) if metrics.status == 200
                       and "setiampolicy" in (m.get("filter") or "").lower()}
        alerting = []
        for p in policies.body or []:
            if p.get("enabled") is False:
                continue
            for cond in p.get("conditions", []):
                text = json.dumps(cond).lower()
                if "setiampolicy" in text or any(f"logging.googleapis.com/user/{m.lower()}" in text
                                                 for m in iam_metrics):
                    alerting.append(p.get("displayName") or short_name(p.get("name", "")))
                    break
        self.add("GC9", PASS if alerting else FAIL,
                 f"Alerting on IAM changes: {', '.join(alerting)}." if alerting
                 else ("A log-based metric for IAM changes exists, but no enabled alerting policy uses it."
                       if iam_metrics else "No alerting policy fires on IAM permission changes (SetIamPolicy)."), ev)

    # ------------------------------------------------ storage
    def buckets(self) -> None:
        resp = self.api.call(("storage", "buckets"), "list", ("--raw",), name="GC10-buckets")
        ev = ["GC10-buckets.json"]
        if resp.status != 200:
            self.unavailable("GC10", resp, ev, "Cloud Storage")
            self.unavailable("GC11", resp, ev, "Cloud Storage")
            return
        buckets = resp.body or []
        if not buckets:
            self.add("GC10", NOT_APPLICABLE, "No Cloud Storage buckets.", ev)
            self.add("GC11", NOT_APPLICABLE, "No Cloud Storage buckets.", ev)
            return

        def iam_cfg(b):
            cfg = b.get("iamConfiguration") or {}
            ubla = (cfg.get("uniformBucketLevelAccess") or {}).get("enabled", b.get("uniform_bucket_level_access"))
            pap = cfg.get("publicAccessPrevention", b.get("public_access_prevention")) or ""
            return bool(ubla), str(pap).lower()

        if len(buckets) > MAX_ITEMS:
            self.notes.append(f"GC10: {len(buckets)} buckets; the first {MAX_ITEMS} were checked one by one.")
        public, no_ubla, unread = [], [], []
        for b in buckets[:MAX_ITEMS]:
            name = b.get("name") or b.get("id", "")
            ubla, pap = iam_cfg(b)
            if not ubla:
                no_ubla.append(name)
            if pap == "enforced":
                continue
            pol = self.api.call(("storage", "buckets"), "get-iam-policy", (f"gs://{name}",),
                                name=f"GC10-bucket-policy-{name}")
            if pol.status != 200:
                unread.append(name)
                continue
            who = sorted({m for bd in (pol.body or {}).get("bindings", []) for m in bd.get("members", [])
                          if m in ("allUsers", "allAuthenticatedUsers")})
            if who:
                public.append(f"{name} ({', '.join(who)})")
        if unread:
            self.notes.append(f"GC10: couldn't read the IAM policy of {len(unread)} bucket(s): {listing(unread)}.")
        checked = min(len(buckets), MAX_ITEMS)
        self.add("GC10", FAIL if public else PASS,
                 f"{len(public)} public bucket(s): {listing(public)}." if public
                 else f"None of {checked} bucket(s) checked is public.", ev, public=public)
        self.add("GC11", FAIL if no_ubla else PASS,
                 f"Uniform bucket-level access off: {listing(no_ubla)}." if no_ubla
                 else f"Uniform bucket-level access on for all {checked} bucket(s).", ev)

    def cloud_sql(self) -> None:
        resp = self.api.call(("sql", "instances"), "list", name="GC12-sql-instances")
        ev = ["GC12-sql-instances.json"]
        if resp.status != 200:
            self.unavailable("GC12", resp, ev, "Cloud SQL Admin")
            return
        instances = resp.body or []
        if not instances:
            self.add("GC12", NOT_APPLICABLE, "No Cloud SQL instances.", ev)
            return
        problems = []
        for inst in instances:
            s, issues = inst.get("settings") or {}, []
            ip = s.get("ipConfiguration") or {}
            if any(n.get("value") in WORLD for n in ip.get("authorizedNetworks", [])):
                issues.append("open to the internet (0.0.0.0/0)")
            if inst.get("instanceType") != "READ_REPLICA_INSTANCE" and \
                    not (s.get("backupConfiguration") or {}).get("enabled"):
                issues.append("automated backups off")
            ssl_mode = ip.get("sslMode", "")
            if not ip.get("requireSsl") and ssl_mode not in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"):
                issues.append("SSL not required")
            if issues:
                problems.append(f"{inst.get('name')} ({inst.get('region', '')}): {', '.join(issues)}")
        self.add("GC12", FAIL if problems else PASS, f"{listing(problems)}." if problems
                 else f"All {len(instances)} instance(s) private to the internet, backed up and requiring SSL "
                      "(Google encrypts the data at rest).", ev)

    # ------------------------------------------------ network and compute
    def firewall(self) -> None:
        resp = self.api.call(("compute", "firewall-rules"), "list", name="GC13-firewall-rules")
        ev = ["GC13-firewall-rules.json"]
        if resp.status != 200:
            self.unavailable("GC13", resp, ev, "Compute Engine")
            return
        open_rules = []
        for rule in resp.body or []:
            if rule.get("direction", "INGRESS") != "INGRESS" or rule.get("disabled"):
                continue
            if not any(r in WORLD for r in rule.get("sourceRanges", [])):
                continue
            ports: set[int] = set()
            for a in rule.get("allowed", []):
                proto = str(a.get("IPProtocol", "")).lower()
                if proto == "all":
                    ports |= set(RISKY_PORTS)
                elif proto in ("tcp", "6"):
                    if not a.get("ports"):
                        ports |= set(RISKY_PORTS)
                    for spec in a.get("ports", []):
                        lo, _, hi = str(spec).partition("-")
                        lo_i, hi_i = int(lo), int(hi or lo)
                        ports |= {p for p in RISKY_PORTS if lo_i <= p <= hi_i}
            if ports:
                what = ", ".join(f"{p} {RISKY_PORTS[p]}" for p in sorted(ports))
                open_rules.append(f"{rule.get('name')} (network {short_name(rule.get('network', ''))}): {what}")
        self.add("GC13", FAIL if open_rules else PASS,
                 f"Open to the internet: {listing(open_rules)}." if open_rules
                 else "No firewall rule opens admin or database ports to the internet.", ev, open_rules=open_rules)

    def networks(self) -> None:
        resp = self.api.call(("compute", "networks"), "list", name="GC14-networks")
        ev = ["GC14-networks.json"]
        if resp.status != 200:
            self.unavailable("GC14", resp, ev, "Compute Engine")
            return
        names = [n.get("name") for n in resp.body or []]
        self.add("GC14", FAIL if "default" in names else PASS,
                 "The 'default' network still exists." if "default" in names
                 else f"No 'default' network ({len(names)} network(s): {listing(names) or 'none'}).", ev)

    def subnets(self) -> None:
        resp = self.api.call(("compute", "networks", "subnets"), "list", name="GC15-subnets")
        ev = ["GC15-subnets.json"]
        if resp.status != 200:
            self.unavailable("GC15", resp, ev, "Compute Engine")
            return
        subnets = [s for s in resp.body or [] if s.get("purpose", "PRIVATE") in ("PRIVATE", "PRIVATE_RFC_1918")]
        if not subnets:
            self.add("GC15", NOT_APPLICABLE, "No VPC subnets.", ev)
            return
        off = [f"{s.get('name')} ({short_name(s.get('region', ''))})" for s in subnets
               if not ((s.get("logConfig") or {}).get("enable") or s.get("enableFlowLogs"))]
        self.add("GC15", FAIL if off else PASS,
                 f"Flow logs off on {len(off)} of {len(subnets)} subnet(s): {listing(off)}." if off
                 else f"Flow logs on for all {len(subnets)} subnet(s).", ev)

    def instances(self) -> None:
        resp = self.api.call(("compute", "instances"), "list", name="GC16-instances")
        ev = ["GC16-instances.json"]
        if resp.status != 200:
            self.unavailable("GC16", resp, ev, "Compute Engine")
            return
        vms = [v for v in resp.body or [] if not str(v.get("name", "")).startswith("gke-")]
        skipped = len(resp.body or []) - len(vms)
        if skipped:
            self.notes.append(f"GC16: {skipped} GKE node VM(s) skipped (GKE manages their service accounts).")
        if not vms:
            self.add("GC16", NOT_APPLICABLE, "No Compute Engine VMs (GKE nodes are not counted).", ev)
            return
        bad = []
        for v in vms:
            for sa in v.get("serviceAccounts", []):
                default = sa.get("email", "").endswith("-compute@developer.gserviceaccount.com")
                full = FULL_ACCESS_SCOPE in sa.get("scopes", [])
                if default or full:
                    why = " and ".join(x for x, on in (("default service account", default),
                                                       ("full access to all Cloud APIs", full)) if on)
                    bad.append(f"{v.get('name')} ({short_name(v.get('zone', ''))}): {why}")
        self.add("GC16", FAIL if bad else PASS, f"{listing(bad)}." if bad
                 else f"None of {len(vms)} VM(s) uses the default service account or full API access.", ev)

    def os_login(self) -> None:
        resp = self.api.call(("compute", "project-info"), "describe", name="GC17-project-metadata")
        ev = ["GC17-project-metadata.json"]
        if resp.status != 200:
            self.unavailable("GC17", resp, ev, "Compute Engine")
            return
        items = ((resp.body or {}).get("commonInstanceMetadata") or {}).get("items", [])
        value = next((str(i.get("value", "")) for i in items if i.get("key") == "enable-oslogin"), "")
        on = value.lower() == "true"
        self.add("GC17", PASS if on else FAIL, "OS Login is on for the project (enable-oslogin = TRUE)." if on
                 else "OS Login is not turned on in the project metadata (unless an organization policy requires it).", ev)


# ---------------------------------------------------------------- findings

def findings_from(project: str, checks: list[dict]) -> list[dict]:
    """Failed checks (control-failure) and review items (access-review), ready
    for export_findings. IDs depend only on project + check, so they stay the
    same month after month."""
    out = []
    target = f"gcp:{project}"
    for c in checks:
        if c["status"] not in FINDING_STATUSES:
            continue
        d = CHECKS[c["id"]]
        out.append({
            "id": scanners.fingerprint("control-failure", target, c["id"], c["id"]),
            "title": f"{c['id']}: {d.title}", "severity": d.severity, "issue_type": "control-failure",
            "file": target, "line": None, "source": f"gcp evidence {c['id']}", "evidence": c["detail"],
            "why": f"Auditors test this control for SOC 2 {', '.join(d.soc2)} / ISO 27001 {', '.join(d.iso27001)}.",
            "fix": d.fix, "soc2": list(d.soc2), "iso27001": list(d.iso27001),
        })
    gc2 = next((c for c in checks if c["id"] == "GC2"), None)
    data = (gc2 or {}).get("data") or {}
    if data.get("owners") or data.get("editors"):
        title, soc2, iso, fix = REVIEW_ITEMS["GC2-owners"]
        out.append({
            "id": scanners.fingerprint("access-review", target, "GC2-owners", "GC2-owners"),
            "title": title, "severity": "low", "issue_type": "access-review", "file": target, "line": None,
            "source": "gcp evidence GC2", "evidence": gc2["detail"],
            "why": f"Auditors ask for a documented access review for SOC 2 {', '.join(soc2)} / ISO 27001 {', '.join(iso)}.",
            "fix": fix, "soc2": list(soc2), "iso27001": list(iso),
        })
    return out


# ---------------------------------------------------------------- writing evidence

LIMITS = [
    "Google Cloud only shows current settings here. Evidence starts with the first run, which is why history.csv "
    "matters.",
    "Only the project's own IAM policy is read: roles granted on the folder or organization, and organization "
    "policies (which can enforce public access prevention or OS Login), are not checked.",
    "2-step verification for people is set in Google Workspace or Cloud Identity, not in the project: check it "
    "there (Admin console > Security > 2-step verification).",
    "GC10 checks bucket IAM policies; object ACLs on buckets without uniform bucket-level access (GC11) are not "
    "read one by one.",
    "GC13 flags firewall rules open to the whole internet on common admin and database ports; it doesn't check "
    "which VMs the rule applies to.",
    "Only read commands are run (list, describe, get-iam-policy), always with --quiet, so gcloud never enables an "
    "API or changes a setting.",
]


def write_evidence(results_dir: str, result: dict, raw: dict[str, dict], calls: list[dict]) -> dict:
    base = Path(results_dir).expanduser().resolve() / "evidence" / "gcp"
    folder = base / result["collected_at"][:10]
    if folder.exists():  # second run on the same day: keep both
        folder = base / result["collected_at"].replace(":", "").replace("-", "")[:15]
    (folder / "raw").mkdir(parents=True, exist_ok=True)
    for name, entry in raw.items():
        (folder / "raw" / f"{safe_name(name)}.json").write_text(json.dumps(entry, indent=2, ensure_ascii=False))
    (folder / "summary.md").write_text(render_summary(result))
    files = sorted(p for p in folder.rglob("*") if p.is_file())
    manifest = {
        "tool": "audit-evidence-kit collect_gcp_evidence",
        "project": result["project"],
        "identity": result["identity"],
        "collected_at": result["collected_at"],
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
            w.writerow(["collected_at", "project", "check", "title", "status", "detail", "evidence_folder"])
        for c in result["checks"]:
            w.writerow([result["collected_at"], result["project"], c["id"], c["title"], c["status"],
                        c["detail"][:300], folder.name])
    return {"folder": str(folder), "summary": str(folder / "summary.md"),
            "manifest": str(folder / "manifest.json"), "history": str(history)}


def render_summary(result: dict) -> str:
    checks = result["checks"]
    counts = {s: sum(c["status"] == s for c in checks) for s in STATUS_LABEL}
    lines = [
        f"# Google Cloud evidence: project {result['project']}",
        "",
        f"- **Collected:** {result['collected_at']} (UTC) as `{result['identity']}`",
        "- **Method:** read-only gcloud commands; every response is in `raw/`, hashed in `manifest.json`",
        f"- **Result:** {counts[PASS]} pass · {counts[FAIL]} fail · {counts[WARN]} to review · {counts[INFO]} info · "
        f"{counts[NOT_APPLICABLE] + counts[NOT_AVAILABLE]} n/a · {counts[ERROR]} error",
        "",
        "| # | Check | Result | SOC 2 | ISO 27001:2022 | Evidence |",
        "|---|---|---|---|---|---|",
    ]
    for c in checks:
        ev = ", ".join(f"[{e}](raw/{safe_name(e[:-5])}.json)" for e in c["evidence"][:4]) or "—"
        lines.append(f"| {c['id']} | {md_escape(c['title'])} | {STATUS_LABEL[c['status']]} | "
                     f"{', '.join(c['soc2'])} | {', '.join(c['iso27001'])} | {ev} |")
    lines += ["", "## Details", ""]
    for c in checks:
        lines += [f"### {c['id']}: {c['title']} — {STATUS_LABEL[c['status']]}", "", md_escape(c["detail"]), ""]
    if result["notes"]:
        lines += ["## Notes", ""] + [f"- {n}" for n in result["notes"]] + [""]
    lines += ["## Limits", ""] + [f"- {lim}" for lim in LIMITS] + [""]
    return "\n".join(lines)


# ---------------------------------------------------------------- entry point

PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$|^[a-z0-9.-]+:[a-z][a-z0-9-]{4,28}[a-z0-9]$")


def resolve_project(api: Api, project: str | None) -> str:
    if not project:
        rc, out, _ = api._run(["gcloud", "config", "get-value", "project", "--quiet"])
        project = out.strip() if rc == 0 else ""
        if not project or project == "(unset)":
            raise GcpError("No project given and gcloud has no default project. Pass the project ID "
                           "(gcloud projects list shows them).")
    if not PROJECT_ID.match(project):
        raise GcpError(f"Not a valid Google Cloud project ID: {project!r} (use the ID, not the display name).")
    return project


def collect(results_dir: str, project: str | None = None, api: Api | None = None,
            now: datetime | None = None) -> dict:
    api = api or Api()
    api.project = resolve_project(api, project or api.project or None)
    col = Collector(api, now)
    col.run()
    checks = [c.as_dict() for c in col.checks]
    result = {
        "project": api.project,
        "identity": col.account,
        "collected_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "checks": checks,
        "notes": col.notes,
    }
    files = write_evidence(results_dir, result, api.raw, api.calls)
    summary = {s: sum(c["status"] == s for c in checks) for s in STATUS_LABEL}
    return {"project": api.project, "identity": col.account, "collected_at": result["collected_at"],
            "summary": {k: v for k, v in summary.items() if v},
            "checks": [{k: c[k] for k in ("id", "title", "status", "detail")} for c in checks],
            "findings": findings_from(api.project, checks), "files": files, "notes": col.notes, "limits": LIMITS}


def main(argv: list[str] | None = None) -> int:
    """`python gcp_evidence.py <results_dir> [--project ID]`: the same collection without Claude."""
    import argparse
    parser = argparse.ArgumentParser(description="Collect read-only SOC 2 / ISO 27001 evidence from Google Cloud.")
    parser.add_argument("results_dir", help="where evidence/gcp/ is written")
    parser.add_argument("--project", help="project ID (default: gcloud's default project)")
    args = parser.parse_args(argv)
    try:
        result = collect(args.results_dir, args.project)
    except (GcpError, ValueError) as exc:
        print(f"error: {exc}")
        return 2
    for c in result["checks"]:
        print(f"{c['id']:>5}  {c['status']:<15} {c['title']}")
    print(f"\nEvidence: {result['files']['folder']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
