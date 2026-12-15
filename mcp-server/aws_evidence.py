"""Collect SOC 2 / ISO 27001 evidence from AWS, read-only.

Uses the user's own AWS CLI login (a profile from ~/.aws). Only list-,
describe- and get- calls are allowed (plus generate-credential-report, which
asks IAM to prepare its user report and changes no setting): Api refuses
anything else. Every response is saved under raw/ so an auditor can re-check
each result. None of these calls return secrets (no key values, no bucket
policies, no parameter values).

Layout written by `write_evidence` (same as the GitHub evidence):

    <results_dir>/evidence/aws/<YYYY-MM-DD>/
        raw/*.json        one file per API response
        summary.md        each check: result, details, evidence files, controls
        manifest.json     SHA-256 of every file, collected_at, AWS identity, API calls
    <results_dir>/evidence/aws/history.csv   one row per run per check

No MCP code lives here, so it can be tested with a fake API (see tests).
"""

import base64
import csv
import io
import json
import re
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import scanners
from github_evidence import (ERROR, FAIL, INFO, NOT_APPLICABLE, NOT_AVAILABLE, PASS, STATUS_LABEL, WARN,
                             CheckDef, md_escape, sha256)

FINDING_STATUSES = {FAIL}
UNUSED_DAYS = 90             # console login / access key not used for this long = unused
KEY_ROTATION_DAYS = 365
MIN_PASSWORD_LENGTH = 14     # CIS AWS Foundations
MAX_ITEMS = 200              # users / buckets looked at one by one
RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle",
               27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 5601: "Kibana", 11211: "Memcached"}
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"

CHECKS: dict[str, CheckDef] = {
    "A1": CheckDef("Root account has MFA", "high", ("CC6.1",), ("A.8.5", "A.8.2"),
                   "Sign in as root and add an MFA device (IAM > Security credentials), preferably a hardware key."),
    "A2": CheckDef("Root account has no access keys", "high", ("CC6.1",), ("A.8.2", "A.5.17"),
                   "Delete the root account's access keys (IAM > Security credentials); use IAM roles instead."),
    "A3": CheckDef("Every console user has MFA", "high", ("CC6.1",), ("A.8.5",),
                   "Add MFA for each listed user, and require it with a policy (or move people to IAM Identity Center with MFA)."),
    "A4": CheckDef("Access keys are used and rotated", "medium", ("CC6.1", "CC6.2"), ("A.5.17", "A.5.18"),
                   f"Delete access keys unused for {UNUSED_DAYS} days, and rotate keys older than {KEY_ROTATION_DAYS} days "
                   "(better: replace long-lived keys with roles)."),
    "A5": CheckDef("Strong IAM password policy", "low", ("CC6.1",), ("A.5.17",),
                   f"IAM > Account settings > Password policy: at least {MIN_PASSWORD_LENGTH} characters, and prevent reuse."),
    "A6": CheckDef("IAM users and admins listed", "low", ("CC6.2", "CC6.3"), ("A.5.15", "A.8.2"),
                   "Review this list in the quarterly access review; keep admin access to as few people as possible."),
    "A7": CheckDef("No unused IAM users", "low", ("CC6.2",), ("A.5.18",),
                   f"Remove IAM users with no console login or key use in {UNUSED_DAYS} days (or confirm why they stay)."),
    "A8": CheckDef("CloudTrail logs every region", "high", ("CC7.2",), ("A.8.15",),
                   "CloudTrail > Create trail: apply to all regions, send to an S3 bucket, and keep it logging."),
    "A9": CheckDef("CloudTrail log file validation on", "medium", ("CC7.2",), ("A.8.15",),
                   "Edit the trail and enable 'Log file validation', so changed or deleted log files can be detected."),
    "A10": CheckDef("GuardDuty is on", "medium", ("CC7.2",), ("A.8.16",),
                    "Enable GuardDuty in each region you use, and send its findings to someone who reads them."),
    "A11": CheckDef("AWS Config records changes", "low", ("CC7.1",), ("A.8.9",),
                    "Enable AWS Config recording in each region you use, so configuration changes are kept."),
    "A12": CheckDef("S3 Block Public Access on for the account", "high", ("CC6.1", "CC6.6"), ("A.8.3",),
                    "S3 > Block Public Access settings for this account: turn on all four settings."),
    "A13": CheckDef("No public S3 buckets", "high", ("CC6.1", "CC6.6"), ("A.8.3",),
                    "Turn on Block Public Access for each listed bucket, or serve public files through CloudFront."),
    "A14": CheckDef("EBS encryption by default", "medium", ("CC6.1",), ("A.8.24",),
                    "EC2 > Settings > EBS encryption: 'Always encrypt new EBS volumes', in each region you use."),
    "A15": CheckDef("Databases encrypted, private and backed up", "high", ("CC6.1", "A1.2"), ("A.8.24", "A.8.13"),
                    "For each listed RDS database: enable encryption (by restoring an encrypted copy), turn off "
                    "public access, and keep automated backups for at least 7 days."),
    "A16": CheckDef("No admin or database ports open to the internet", "high", ("CC6.6",), ("A.8.20",),
                    "Remove 0.0.0.0/0 and ::/0 from the listed security group rules; use a VPN, SSM Session "
                    "Manager or an IP allow list instead."),
    "A17": CheckDef("Backup plans exist", "low", ("A1.2",), ("A.8.13",),
                    "Create an AWS Backup plan for production data (or document the backups you use instead)."),
}

REVIEW_ITEMS = {
    "A6-admins": ("A6: Confirm who needs AWS admin access", ("CC6.2", "CC6.3"), ("A.8.2", "A.5.18"),
                  "Confirm each person still needs AdministratorAccess; give the others a narrower role."),
    "A7": ("A7: Unused IAM users", ("CC6.2",), ("A.5.18",), CHECKS["A7"].fix),
}

READ_ONLY = re.compile(r"^(list|describe|get)-[a-z0-9-]+$")
ALLOWED = {("iam", "generate-credential-report")}   # prepares IAM's user report; changes no setting


# ---------------------------------------------------------------- AWS access

class AwsError(RuntimeError):
    pass


@dataclass
class Response:
    status: int          # 200, or 403 / 404 / 400 from the error code
    body: object
    code: str = ""       # AWS error code, e.g. AccessDenied


NOT_FOUND = ("NoSuch", "NotFound", "ReportNotPresent")
DENIED = ("AccessDenied", "UnauthorizedOperation", "AuthorizationError", "UnrecognizedClient")


@dataclass
class Api:
    """Read-only wrapper around the `aws` CLI. Records every call and keeps each
    response so it can be written to raw/ as evidence."""
    profile: str | None = None
    raw: dict[str, dict] = field(default_factory=dict)
    calls: list[dict] = field(default_factory=list)

    def _run(self, cmd: list[str]) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        except FileNotFoundError as exc:
            raise AwsError("AWS CLI is not installed. Install it with: brew install awscli") from exc
        except subprocess.TimeoutExpired as exc:
            raise AwsError(f"aws {cmd[1]} {cmd[2]} timed out") from exc
        return proc.returncode, proc.stdout, proc.stderr

    def call(self, service: str, op: str, args: tuple[str, ...] = (), region: str | None = None,
             name: str | None = None) -> Response:
        if not READ_ONLY.match(op) and (service, op) not in ALLOWED:
            raise AwsError(f"Refusing a non-read-only AWS call: {service} {op}")
        cmd = ["aws", service, op, *args, "--output", "json"]
        if self.profile:
            cmd += ["--profile", self.profile]
        if region:
            cmd += ["--region", region]
        rc, out, err = self._run(cmd)
        resp = parse_cli(rc, out, err)
        at = now_iso()
        self.calls.append({"call": f"{service} {op}", "args": list(args), "region": region or "",
                           "status": resp.status, **({"error": resp.code} if resp.code else {}), "at": at})
        if name:
            self.raw[name] = {"call": f"aws {service} {op} {' '.join(args)}".strip(), "region": region or "",
                              "status": resp.status, "collected_at": at, "body": resp.body}
        return resp


def parse_cli(rc: int, out: str, err: str) -> Response:
    if rc == 0:
        try:
            return Response(200, json.loads(out) if out.strip() else None)
        except json.JSONDecodeError:
            return Response(200, out)
    text = (err or out).strip()
    lowered = text.lower()
    if "unable to locate credentials" in lowered or "could not be found" in lowered and "profile" in lowered:
        raise AwsError(f"AWS CLI has no login for this profile: {text[:200]}. Run: aws configure "
                       "(or aws sso login --profile <name>)")
    if "expiredtoken" in lowered or "token has expired" in lowered or "sso session" in lowered:
        raise AwsError("The AWS login has expired. Sign in again (aws sso login --profile <name>).")
    m = re.search(r"\(([A-Za-z.]+)\)", text)
    code = m.group(1) if m else "Error"
    status = 404 if any(code.startswith(n) or n in code for n in NOT_FOUND) else \
        403 if any(d in code for d in DENIED) else 400
    return Response(status, {"error": code, "message": text[:300]}, code)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_time(value: str | None) -> datetime | None:
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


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


def listing(items: list[str], limit: int = 15) -> str:
    shown = "; ".join(items[:limit])
    return shown + (f"; and {len(items) - limit} more" if len(items) > limit else "")


class Collector:
    def __init__(self, api: Api, regions: list[str], now: datetime | None = None, wait_seconds: float = 2.0):
        self.api, self.regions = api, regions
        self.now = now or datetime.now(timezone.utc)
        self.wait_seconds = wait_seconds
        self.checks: list[Check] = []
        self.notes: list[str] = []
        self.account = self.arn = ""
        self.report: list[dict] | None = None      # IAM credential report rows

    def add(self, cid: str, status: str, detail: str, evidence: list[str], **data) -> None:
        self.checks.append(Check(cid, status, detail, evidence, data))

    def days_ago(self, value: str | None) -> int | None:
        t = parse_time(value)
        return (self.now - t).days if t else None

    def unavailable(self, cid: str, resp: Response, evidence: list[str]) -> None:
        if resp.status == 403:
            self.add(cid, NOT_AVAILABLE, f"No permission to read this ({resp.code}). Use a profile with the "
                     "AWS managed SecurityAudit or ReadOnlyAccess policy.", evidence)
        else:
            self.add(cid, ERROR, f"AWS returned {resp.code or resp.status}.", evidence)

    # ------------------------------------------------ run
    def run(self) -> None:
        who = self.api.call("sts", "get-caller-identity", name="identity")
        if who.status != 200:
            raise AwsError(f"Can't sign in to AWS: {who.code} {(who.body or {}).get('message', '')}")
        self.account, self.arn = who.body.get("Account", ""), who.body.get("Arn", "")
        for step in (self.root_account, self.credential_report, self.password_policy, self.users_and_admins,
                     self.cloudtrail, self.guardduty, self.config_recorder, self.s3_account_block,
                     self.s3_buckets, self.ebs_default, self.databases, self.security_groups, self.backups):
            try:
                step()
            except AwsError:
                raise
            except Exception as exc:  # one broken check must not stop the evidence run
                self.notes.append(f"{step.__name__} failed unexpectedly: {exc}")
        order = {cid: i for i, cid in enumerate(CHECKS)}
        self.checks.sort(key=lambda c: order[c.id])

    # ------------------------------------------------ identity
    def root_account(self) -> None:
        resp = self.api.call("iam", "get-account-summary", name="A1-account-summary")
        ev = ["A1-account-summary.json"]
        if resp.status != 200:
            self.unavailable("A1", resp, ev)
            self.unavailable("A2", resp, ev)
            return
        s = resp.body.get("SummaryMap", {})
        mfa, keys = s.get("AccountMFAEnabled") == 1, s.get("AccountAccessKeysPresent", 0) > 0
        self.add("A1", PASS if mfa else FAIL, "The root account has MFA." if mfa else "The root account has no MFA.", ev)
        self.add("A2", FAIL if keys else PASS,
                 "The root account has access keys." if keys else "The root account has no access keys.", ev)

    def credential_report(self) -> None:
        ev = ["A3-credential-report.json"]
        self.api.call("iam", "generate-credential-report")
        resp = Response(404, None)
        for _ in range(10):
            resp = self.api.call("iam", "get-credential-report")
            if resp.status == 200 or resp.code not in ("ReportNotPresent", "ReportInProgress", "ReportExpired"):
                break
            time.sleep(self.wait_seconds)
            self.api.call("iam", "generate-credential-report")
        if resp.status != 200:
            for cid in ("A3", "A4", "A7"):
                self.unavailable(cid, resp, ev)
            return
        text = base64.b64decode(resp.body.get("Content", "")).decode("utf-8", "replace")
        self.api.raw["A3-credential-report"] = {"call": "aws iam get-credential-report (Content decoded)",
                                                "generated": resp.body.get("GeneratedTime"), "csv": text}
        self.report = list(csv.DictReader(io.StringIO(text)))
        users = [r for r in self.report if r.get("user") != "<root_account>"]

        console = [r for r in users if r.get("password_enabled") == "true"]
        no_mfa = [r["user"] for r in console if r.get("mfa_active") != "true"]
        if not console:
            self.add("A3", NOT_APPLICABLE, "No IAM user has a console password (people may sign in through "
                     "IAM Identity Center or another identity provider: check MFA there).", ev)
        else:
            self.add("A3", FAIL if no_mfa else PASS,
                     f"{len(no_mfa)} of {len(console)} console user(s) have no MFA: {listing(no_mfa)}." if no_mfa
                     else f"All {len(console)} console user(s) have MFA.", ev, without_mfa=no_mfa)

        unused, old = [], []
        for r in self.report:
            for n in ("1", "2"):
                if r.get(f"access_key_{n}_active") != "true":
                    continue
                label = f"{r['user']} key {n}"
                used = self.days_ago(r.get(f"access_key_{n}_last_used_date"))
                rotated = self.days_ago(r.get(f"access_key_{n}_last_rotated"))
                if (used is None and (rotated or 0) > UNUSED_DAYS) or (used or 0) > UNUSED_DAYS:
                    unused.append(f"{label} (last used: {'never' if used is None else f'{used} days ago'})")
                elif rotated is not None and rotated > KEY_ROTATION_DAYS:
                    old.append(f"{label} ({rotated} days old)")
        problems = unused + old
        total = sum(r.get(f"access_key_{n}_active") == "true" for r in self.report for n in ("1", "2"))
        self.add("A4", FAIL if problems else PASS,
                 (f"Unused for {UNUSED_DAYS}+ days: {listing(unused) or 'none'}. Not rotated for "
                  f"{KEY_ROTATION_DAYS}+ days: {listing(old) or 'none'}.") if problems
                 else f"{total} active access key(s), all used and rotated.", ev)

        idle = []
        for r in users:
            created = self.days_ago(r.get("user_creation_time")) or 0
            last = [self.days_ago(r.get(k)) for k in ("password_last_used", "access_key_1_last_used_date",
                                                      "access_key_2_last_used_date")]
            recent = [d for d in last if d is not None]
            if created > UNUSED_DAYS and (not recent or min(recent) > UNUSED_DAYS):
                idle.append(f"{r['user']} (last activity: {f'{min(recent)} days ago' if recent else 'never'})")
        self.add("A7", WARN if idle else PASS,
                 f"{len(idle)} IAM user(s) not used for {UNUSED_DAYS}+ days: {listing(idle)}." if idle
                 else f"Every IAM user was active in the last {UNUSED_DAYS} days.", ev, idle_users=idle)

    def password_policy(self) -> None:
        resp = self.api.call("iam", "get-account-password-policy", name="A5-password-policy")
        ev = ["A5-password-policy.json"]
        console = [r for r in self.report or [] if r.get("password_enabled") == "true"
                   and r.get("user") != "<root_account>"]
        if resp.status == 404:
            if self.report is not None and not console:
                self.add("A5", NOT_APPLICABLE, "No password policy, but no IAM user has a console password.", ev)
            else:
                self.add("A5", FAIL, "No IAM password policy is set (AWS defaults apply).", ev)
            return
        if resp.status != 200:
            self.unavailable("A5", resp, ev)
            return
        p = resp.body.get("PasswordPolicy", {})
        length = p.get("MinimumPasswordLength", 0)
        ok = length >= MIN_PASSWORD_LENGTH
        self.add("A5", PASS if ok else FAIL, f"Minimum length {length} (needs {MIN_PASSWORD_LENGTH}); reuse "
                 f"prevention: {p.get('PasswordReusePrevention', 'off')}.", ev)

    def users_and_admins(self) -> None:
        resp = self.api.call("iam", "list-users", name="A6-users")
        ev = ["A6-users.json"]
        if resp.status != 200:
            self.unavailable("A6", resp, ev)
            return
        users = [u["UserName"] for u in resp.body.get("Users", [])]
        if len(users) > MAX_ITEMS:
            self.notes.append(f"A6: {len(users)} IAM users; admin rights checked for the first {MAX_ITEMS}.")
        admins, group_admin = [], {}
        for user in users[:MAX_ITEMS]:
            attached = self.api.call("iam", "list-attached-user-policies", ("--user-name", user),
                                     name=f"A6-policies-{user}")
            groups = self.api.call("iam", "list-groups-for-user", ("--user-name", user), name=f"A6-groups-{user}")
            is_admin = any(p.get("PolicyArn") == ADMIN_POLICY
                           for p in (attached.body or {}).get("AttachedPolicies", [])) if attached.status == 200 else False
            for g in (groups.body or {}).get("Groups", []) if groups.status == 200 else []:
                name = g["GroupName"]
                if name not in group_admin:
                    gp = self.api.call("iam", "list-attached-group-policies", ("--group-name", name),
                                       name=f"A6-group-policies-{name}")
                    group_admin[name] = gp.status == 200 and any(
                        p.get("PolicyArn") == ADMIN_POLICY for p in gp.body.get("AttachedPolicies", []))
                is_admin |= group_admin[name]
            if is_admin:
                admins.append(user)
        self.add("A6", INFO, f"{len(users)} IAM user(s); with AdministratorAccess: {', '.join(admins) or 'none'}. "
                 "Roles (including IAM Identity Center) are not listed: review those in IAM Identity Center.",
                 ev, users=users, admins=admins)

    # ------------------------------------------------ logging and monitoring
    def cloudtrail(self) -> None:
        resp = self.api.call("cloudtrail", "describe-trails", region=self.regions[0], name="A8-trails")
        ev = ["A8-trails.json"]
        if resp.status != 200:
            self.unavailable("A8", resp, ev)
            self.unavailable("A9", resp, ev)
            return
        good = []
        for t in resp.body.get("trailList", []):
            if not t.get("IsMultiRegionTrail"):
                continue
            st = self.api.call("cloudtrail", "get-trail-status", ("--name", t["TrailARN"]),
                               region=t.get("HomeRegion"), name=f"A8-status-{t['Name']}")
            if st.status == 200 and st.body.get("IsLogging"):
                good.append(t)
        if not good:
            self.add("A8", FAIL, "No multi-region CloudTrail trail is logging.", ev)
            self.add("A9", NOT_APPLICABLE, "No logging multi-region trail (see A8).", ev)
            return
        names = [t["Name"] for t in good]
        self.add("A8", PASS, f"Multi-region trail(s) logging: {', '.join(names)}.", ev)
        valid = [t["Name"] for t in good if t.get("LogFileValidationEnabled")]
        self.add("A9", PASS if valid else FAIL,
                 f"Log file validation on: {', '.join(valid)}." if valid
                 else f"Log file validation is off on {', '.join(names)}.", ev)

    def per_region(self, cid: str, service: str, op: str, ok, describe: str) -> None:
        """Run one read call in each region; `ok(body, region)` says whether the region passes."""
        failed, denied, ev = [], [], []
        for region in self.regions:
            resp = self.api.call(service, op, region=region, name=f"{cid}-{op}-{region}")
            ev.append(f"{cid}-{op}-{region}.json")
            if resp.status == 403:
                denied.append(region)
            elif resp.status != 200 or not ok(resp.body, region):
                failed.append(region)
        if denied and len(denied) == len(self.regions):
            self.add(cid, NOT_AVAILABLE, "No permission to read this in any region. Use a profile with the "
                     "AWS managed SecurityAudit or ReadOnlyAccess policy.", ev)
            return
        checked = [r for r in self.regions if r not in denied]
        self.add(cid, FAIL if failed else PASS,
                 f"Not {describe} in: {', '.join(failed)}." if failed
                 else f"{describe.capitalize()} in every region checked ({', '.join(checked)}).", ev)

    def guardduty(self) -> None:
        def enabled(body, region):
            for det in (body or {}).get("DetectorIds", []):
                d = self.api.call("guardduty", "get-detector", ("--detector-id", det), region=region,
                                  name=f"A10-detector-{region}")
                if d.status == 200 and d.body.get("Status") == "ENABLED":
                    return True
            return False
        self.per_region("A10", "guardduty", "list-detectors", enabled, "enabled")

    def config_recorder(self) -> None:
        self.per_region("A11", "configservice", "describe-configuration-recorder-status",
                        lambda b, r: any(s.get("recording") for s in (b or {}).get("ConfigurationRecordersStatus", [])),
                        "recording")

    def ebs_default(self) -> None:
        self.per_region("A14", "ec2", "get-ebs-encryption-by-default",
                        lambda b, r: bool((b or {}).get("EbsEncryptionByDefault")), "on")

    # ------------------------------------------------ data
    def s3_account_block(self) -> None:
        resp = self.api.call("s3control", "get-public-access-block", ("--account-id", self.account),
                             region=self.regions[0], name="A12-account-public-access-block")
        ev = ["A12-account-public-access-block.json"]
        self.account_blocked = False
        if resp.status == 404:
            self.add("A12", FAIL, "No account-level S3 Block Public Access setting.", ev)
        elif resp.status != 200:
            self.unavailable("A12", resp, ev)
        else:
            cfg = resp.body.get("PublicAccessBlockConfiguration", {})
            off = [k for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
                   if not cfg.get(k)]
            self.account_blocked = not off
            self.add("A12", FAIL if off else PASS, f"Off: {', '.join(off)}." if off else "All four settings on.", ev)

    def s3_buckets(self) -> None:
        resp = self.api.call("s3api", "list-buckets", name="A13-buckets")
        ev = ["A13-buckets.json"]
        if resp.status != 200:
            self.unavailable("A13", resp, ev)
            return
        buckets = [b["Name"] for b in resp.body.get("Buckets", [])]
        if not buckets:
            self.add("A13", NOT_APPLICABLE, "No S3 buckets.", ev)
            return
        if self.account_blocked:
            self.add("A13", PASS, f"{len(buckets)} bucket(s); account-level Block Public Access (A12) stops all "
                     "public access.", ev)
            return
        if len(buckets) > MAX_ITEMS:
            self.notes.append(f"A13: {len(buckets)} buckets; the first {MAX_ITEMS} were checked one by one.")
        public, unknown = [], []
        for b in buckets[:MAX_ITEMS]:
            loc = self.api.call("s3api", "get-bucket-location", ("--bucket", b))
            region = ((loc.body or {}).get("LocationConstraint") or "us-east-1") if loc.status == 200 else None
            block = self.api.call("s3api", "get-public-access-block", ("--bucket", b), region=region,
                                  name=f"A13-block-{b}")
            cfg = (block.body or {}).get("PublicAccessBlockConfiguration", {}) if block.status == 200 else {}
            if cfg.get("BlockPublicPolicy") and cfg.get("RestrictPublicBuckets") and cfg.get("IgnorePublicAcls"):
                continue
            st = self.api.call("s3api", "get-bucket-policy-status", ("--bucket", b), region=region,
                               name=f"A13-policy-status-{b}")
            if st.status == 200 and (st.body or {}).get("PolicyStatus", {}).get("IsPublic"):
                public.append(f"{b} (bucket policy)")
                continue
            acl = self.api.call("s3api", "get-bucket-acl", ("--bucket", b), region=region, name=f"A13-acl-{b}")
            if acl.status == 200 and any("AllUsers" in (g.get("Grantee", {}).get("URI") or "")
                                         or "AuthenticatedUsers" in (g.get("Grantee", {}).get("URI") or "")
                                         for g in acl.body.get("Grants", [])):
                public.append(f"{b} (ACL)")
            elif acl.status != 200 and st.status not in (200, 404):
                unknown.append(b)
        if unknown:
            self.notes.append(f"A13: couldn't read the settings of {len(unknown)} bucket(s): {listing(unknown)}.")
        self.add("A13", FAIL if public else PASS,
                 f"{len(public)} public bucket(s): {listing(public)}." if public
                 else f"None of {min(len(buckets), MAX_ITEMS)} bucket(s) checked is public.", ev, public=public)

    def databases(self) -> None:
        problems, count, ev, denied = [], 0, [], 0
        for region in self.regions:
            resp = self.api.call("rds", "describe-db-instances", region=region, name=f"A15-db-instances-{region}")
            ev.append(f"A15-db-instances-{region}.json")
            if resp.status == 403:
                denied += 1
                continue
            for db in (resp.body or {}).get("DBInstances", []) if resp.status == 200 else []:
                count += 1
                name, issues = f"{db.get('DBInstanceIdentifier')} ({region})", []
                if not db.get("StorageEncrypted"):
                    issues.append("not encrypted")
                if db.get("PubliclyAccessible"):
                    issues.append("publicly accessible")
                if (db.get("BackupRetentionPeriod") or 0) < 7:
                    issues.append(f"backups kept {db.get('BackupRetentionPeriod') or 0} days")
                if issues:
                    problems.append(f"{name}: {', '.join(issues)}")
        if denied == len(self.regions):
            self.add("A15", NOT_AVAILABLE, "No permission to list RDS databases.", ev)
        elif not count:
            self.add("A15", NOT_APPLICABLE, "No RDS databases in the regions checked.", ev)
        else:
            self.add("A15", FAIL if problems else PASS, f"{listing(problems)}." if problems
                     else f"All {count} database(s) encrypted, private, with 7+ days of backups.", ev)

    # ------------------------------------------------ network and backups
    def security_groups(self) -> None:
        open_rules, ev, denied = [], [], 0
        for region in self.regions:
            resp = self.api.call("ec2", "describe-security-groups", region=region, name=f"A16-security-groups-{region}")
            ev.append(f"A16-security-groups-{region}.json")
            if resp.status == 403:
                denied += 1
                continue
            for sg in (resp.body or {}).get("SecurityGroups", []) if resp.status == 200 else []:
                for rule in sg.get("IpPermissions", []):
                    world = [r.get("CidrIp") for r in rule.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"] + \
                            [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
                    if not world:
                        continue
                    if rule.get("IpProtocol") == "-1":
                        ports = list(RISKY_PORTS)
                    elif rule.get("IpProtocol") in ("tcp", "6"):
                        lo, hi = rule.get("FromPort", 0), rule.get("ToPort", 65535)
                        ports = [p for p in RISKY_PORTS if lo <= p <= hi]
                    else:
                        ports = []
                    if ports:
                        what = "all ports" if rule.get("IpProtocol") == "-1" else \
                            ", ".join(f"{p} {RISKY_PORTS[p]}" for p in sorted(ports))
                        open_rules.append(f"{sg['GroupId']} {sg.get('GroupName', '')} ({region}): {what}")
        if denied == len(self.regions):
            self.add("A16", NOT_AVAILABLE, "No permission to list security groups.", ev)
            return
        self.add("A16", FAIL if open_rules else PASS,
                 f"Open to the internet: {listing(open_rules)}." if open_rules
                 else "No security group opens admin or database ports to the internet.", ev, open_rules=open_rules)

    def backups(self) -> None:
        plans, ev, denied = 0, [], 0
        for region in self.regions:
            resp = self.api.call("backup", "list-backup-plans", region=region, name=f"A17-backup-plans-{region}")
            ev.append(f"A17-backup-plans-{region}.json")
            if resp.status == 403:
                denied += 1
            elif resp.status == 200:
                plans += len(resp.body.get("BackupPlansList", []))
        if denied == len(self.regions):
            self.add("A17", NOT_AVAILABLE, "No permission to list AWS Backup plans.", ev)
            return
        self.add("A17", PASS if plans else WARN,
                 f"{plans} AWS Backup plan(s)." if plans
                 else "No AWS Backup plans. Fine if backups are handled another way (e.g. RDS automated backups, "
                      "A15): say which in the report.", ev)


# ---------------------------------------------------------------- findings

def findings_from(account: str, checks: list[dict]) -> list[dict]:
    """Failed checks (control-failure) and review items (access-review), ready
    for export_findings. IDs depend only on account + check, so they stay the
    same month after month."""
    out = []
    target = f"aws:{account}"
    for c in checks:
        if c["status"] not in FINDING_STATUSES:
            continue
        d = CHECKS[c["id"]]
        out.append({
            "id": scanners.fingerprint("control-failure", target, c["id"], c["id"]),
            "title": f"{c['id']}: {d.title}", "severity": d.severity, "issue_type": "control-failure",
            "file": target, "line": None, "source": f"aws evidence {c['id']}", "evidence": c["detail"],
            "why": f"Auditors test this control for SOC 2 {', '.join(d.soc2)} / ISO 27001 {', '.join(d.iso27001)}.",
            "fix": d.fix, "soc2": list(d.soc2), "iso27001": list(d.iso27001),
        })
    by_id = {c["id"]: c for c in checks}
    items = []
    admins = ((by_id.get("A6") or {}).get("data") or {}).get("admins")
    if admins:
        items.append(("A6-admins", f"IAM users with AdministratorAccess: {', '.join(admins)}."))
    if (by_id.get("A7") or {}).get("status") == WARN:
        items.append(("A7", by_id["A7"]["detail"]))
    for key, evidence in items:
        title, soc2, iso, fix = REVIEW_ITEMS[key]
        out.append({
            "id": scanners.fingerprint("access-review", target, key, key),
            "title": title, "severity": "low", "issue_type": "access-review", "file": target, "line": None,
            "source": f"aws evidence {key.split('-')[0]}", "evidence": evidence,
            "why": f"Auditors ask for a documented access review for SOC 2 {', '.join(soc2)} / ISO 27001 {', '.join(iso)}.",
            "fix": fix, "soc2": list(soc2), "iso27001": list(iso),
        })
    return out


# ---------------------------------------------------------------- writing evidence

LIMITS = [
    "AWS only shows current settings here. Evidence starts with the first run, which is why history.csv matters.",
    "Regional checks (GuardDuty, AWS Config, EBS encryption, RDS, security groups, AWS Backup) cover only the "
    "regions listed in the summary.",
    "IAM roles and IAM Identity Center users are not reviewed for MFA or admin rights: check them in IAM Identity "
    "Center (or your identity provider).",
    "A16 flags rules open to the whole internet on common admin and database ports; it doesn't check whether the "
    "security group is attached to anything.",
    "Only read calls are made (list, describe, get), plus generate-credential-report, which prepares IAM's user "
    "report and changes no setting.",
]


def write_evidence(results_dir: str, result: dict, raw: dict[str, dict], calls: list[dict]) -> dict:
    base = Path(results_dir).expanduser().resolve() / "evidence" / "aws"
    folder = base / result["collected_at"][:10]
    if folder.exists():  # second run on the same day: keep both
        folder = base / result["collected_at"].replace(":", "").replace("-", "")[:15]
    (folder / "raw").mkdir(parents=True, exist_ok=True)
    for name, entry in raw.items():
        (folder / "raw" / f"{safe_name(name)}.json").write_text(json.dumps(entry, indent=2, ensure_ascii=False))
    (folder / "summary.md").write_text(render_summary(result))
    files = sorted(p for p in folder.rglob("*") if p.is_file())
    manifest = {
        "tool": "audit-evidence-kit collect_aws_evidence",
        "account": result["account"],
        "identity": result["identity"],
        "regions": result["regions"],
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
            w.writerow(["collected_at", "account", "check", "title", "status", "detail", "evidence_folder"])
        for c in result["checks"]:
            w.writerow([result["collected_at"], result["account"], c["id"], c["title"], c["status"],
                        c["detail"][:300], folder.name])
    return {"folder": str(folder), "summary": str(folder / "summary.md"),
            "manifest": str(folder / "manifest.json"), "history": str(history)}


def safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def render_summary(result: dict) -> str:
    checks = result["checks"]
    counts = {s: sum(c["status"] == s for c in checks) for s in STATUS_LABEL}
    lines = [
        f"# AWS evidence: account {result['account']}",
        "",
        f"- **Collected:** {result['collected_at']} (UTC) as `{result['identity']}`",
        f"- **Regions checked:** {', '.join(result['regions'])}",
        "- **Method:** read-only AWS CLI calls; every response is in `raw/`, hashed in `manifest.json`",
        f"- **Result:** {counts[PASS]} pass · {counts[FAIL]} fail · {counts[WARN]} to review · {counts[INFO]} info · "
        f"{counts[NOT_APPLICABLE] + counts[NOT_AVAILABLE]} n/a · {counts[ERROR]} error",
        "",
        "| # | Check | Result | SOC 2 | ISO 27001:2022 | Evidence |",
        "|---|---|---|---|---|---|",
    ]
    for c in checks:
        ev = ", ".join(f"[{e}](raw/{safe_name(e[:-5])}.json)" for e in c["evidence"][:4]) or "—"
        if len(c["evidence"]) > 4:
            ev += f" (+{len(c['evidence']) - 4})"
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

def resolve_regions(api: Api, regions: list[str] | None) -> list[str]:
    if regions and regions != ["all"]:
        return regions
    if regions == ["all"]:
        resp = api.call("ec2", "describe-regions", region="us-east-1", name="regions")
        if resp.status != 200:
            raise AwsError(f"Can't list regions: {resp.code}")
        return sorted(r["RegionName"] for r in resp.body.get("Regions", []))
    cmd = ["aws", "configure", "get", "region"] + (["--profile", api.profile] if api.profile else [])
    rc, out, _ = api._run(cmd)
    return [out.strip()] if rc == 0 and out.strip() else ["us-east-1"]


def collect(results_dir: str, profile: str | None = None, regions: list[str] | None = None,
            api: Api | None = None, now: datetime | None = None, wait_seconds: float = 2.0) -> dict:
    api = api or Api(profile)
    regions = resolve_regions(api, regions)
    col = Collector(api, regions, now, wait_seconds)
    col.run()
    checks = [c.as_dict() for c in col.checks]
    result = {
        "account": col.account,
        "identity": col.arn,
        "regions": regions,
        "collected_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "checks": checks,
        "notes": col.notes,
    }
    files = write_evidence(results_dir, result, api.raw, api.calls)
    summary = {s: sum(c["status"] == s for c in checks) for s in STATUS_LABEL}
    return {"account": col.account, "identity": col.arn, "regions": regions, "collected_at": result["collected_at"],
            "summary": {k: v for k, v in summary.items() if v},
            "checks": [{k: c[k] for k in ("id", "title", "status", "detail")} for c in checks],
            "findings": findings_from(col.account, checks), "files": files, "notes": col.notes, "limits": LIMITS}


def main(argv: list[str] | None = None) -> int:
    """`python aws_evidence.py <results_dir> [--profile p] [--regions r1 r2|all]`:
    the same collection without Claude."""
    import argparse
    parser = argparse.ArgumentParser(description="Collect read-only SOC 2 / ISO 27001 evidence from AWS.")
    parser.add_argument("results_dir", help="where evidence/aws/ is written")
    parser.add_argument("--profile", help="AWS CLI profile (default: the default profile)")
    parser.add_argument("--regions", nargs="+", help="regions to check, or 'all' (default: the profile's region)")
    args = parser.parse_args(argv)
    try:
        result = collect(args.results_dir, args.profile, args.regions)
    except (AwsError, ValueError) as exc:
        print(f"error: {exc}")
        return 2
    for c in result["checks"]:
        print(f"{c['id']:>4}  {c['status']:<15} {c['title']}")
    print(f"\nEvidence: {result['files']['folder']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
