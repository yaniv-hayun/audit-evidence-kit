"""Google Cloud evidence collector, against a fake gcloud: no real project is touched."""

import csv
import json
from datetime import datetime, timezone

import pytest

import gcp_evidence as gcp
from gcp_evidence import Api, GcpError

NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)
PROJECT = "acme-prod-123"

GOOD_POLICY = {
    "bindings": [
        {"role": "roles/owner", "members": ["user:dana@acme.io"]},
        {"role": "roles/editor", "members": ["serviceAccount:123@cloudservices.gserviceaccount.com"]},
        {"role": "roles/storage.objectViewer", "members": ["serviceAccount:app@acme-prod-123.iam.gserviceaccount.com"]},
    ],
    "auditConfigs": [{"service": "allServices", "auditLogConfigs": [
        {"logType": "ADMIN_READ"}, {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}],
}

GOOD = {
    ("auth", "list"): (0, [{"account": "auditor@acme.io", "status": "ACTIVE"}]),
    ("projects", "describe"): (0, {"projectId": PROJECT, "projectNumber": "123"}),
    ("projects", "get-iam-policy"): (0, GOOD_POLICY),
    ("iam", "service-accounts", "list"): (0, [{"email": "app@acme-prod-123.iam.gserviceaccount.com"}]),
    ("iam", "service-accounts", "keys", "list"): (0, [{"name": "projects/p/serviceAccounts/a/keys/abcdef123",
                                                       "validAfterTime": "2026-11-01T00:00:00Z"}]),
    ("services", "api-keys", "list"): (0, [{"displayName": "maps", "restrictions": {
        "browserKeyRestrictions": {"allowedReferrers": ["acme.io/*"]}, "apiTargets": [{"service": "maps"}]}}]),
    ("logging", "sinks", "list"): (0, [{"name": "all-logs", "destination": "storage.googleapis.com/logs", "filter": ""}]),
    ("logging", "buckets", "list"): (0, [{"name": "projects/p/locations/global/buckets/_Default", "retentionDays": 30}]),
    ("logging", "metrics", "list"): (0, [{"name": "iam-changes", "filter": 'protoPayload.methodName="SetIamPolicy"'}]),
    ("monitoring", "policies", "list"): (0, [{"displayName": "IAM changed", "enabled": True, "conditions": [
        {"conditionThreshold": {"filter": 'metric.type="logging.googleapis.com/user/iam-changes"'}}]}]),
    ("storage", "buckets", "list"): (0, [{"name": "acme-data", "iamConfiguration": {
        "uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"}}]),
    ("sql", "instances", "list"): (0, [{"name": "prod-db", "region": "us-central1", "instanceType": "CLOUD_SQL_INSTANCE",
                                        "settings": {"ipConfiguration": {"ipv4Enabled": False, "sslMode": "ENCRYPTED_ONLY"},
                                                     "backupConfiguration": {"enabled": True}}}]),
    ("compute", "firewall-rules", "list"): (0, [{"name": "allow-https", "network": "n/vpc", "direction": "INGRESS",
                                                 "sourceRanges": ["0.0.0.0/0"],
                                                 "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]}]),
    ("compute", "networks", "list"): (0, [{"name": "vpc"}]),
    ("compute", "networks", "subnets", "list"): (0, [{"name": "app", "region": "r/us-central1", "logConfig": {"enable": True}}]),
    ("compute", "instances", "list"): (0, [{"name": "web", "zone": "z/us-central1-a", "serviceAccounts": [
        {"email": "app@acme-prod-123.iam.gserviceaccount.com", "scopes": ["https://www.googleapis.com/auth/logging.write"]}]}]),
    ("compute", "project-info", "describe"): (0, {"commonInstanceMetadata": {"items": [
        {"key": "enable-oslogin", "value": "TRUE"}]}}),
}


def err(text):
    return (1, f"ERROR: (gcloud.x) {text}")


DENIED = err("PERMISSION_DENIED: The caller does not have permission")
DISABLED = err("API [compute.googleapis.com] not enabled on project [123].")


class FakeApi(Api):
    def __init__(self, responses, **kw):
        super().__init__(**kw)
        self.responses = responses
        self.commands = []

    def _run(self, cmd):
        self.commands.append(cmd)
        if cmd[1:3] == ["config", "get-value"]:
            return 0, PROJECT + "\n", ""
        words = tuple(w for w in cmd[1:] if not w.startswith("-") and not w.startswith("gs://")
                      and w not in (PROJECT,) and "@" not in w)
        out = self.responses.get(words, DENIED)
        if isinstance(out[1], str):
            return out[0], "", out[1]
        return out[0], json.dumps(out[1]), ""


def run(tmp_path, changes=None, project=PROJECT):
    api = FakeApi({**GOOD, **(changes or {})})
    result = gcp.collect(str(tmp_path), project, api=api, now=NOW)
    return result, {c["id"]: c for c in result["checks"]}, api


def test_well_configured_project_passes(tmp_path):
    result, checks, _ = run(tmp_path)
    assert {cid: c["status"] for cid, c in checks.items() if c["status"] != "pass"} == {"GC2": "info"}
    assert "Owners: user:dana@acme.io" in checks["GC2"]["detail"]
    assert "cloudservices" not in checks["GC2"]["detail"]          # Google-managed agents left out
    assert [f["issue_type"] for f in result["findings"]] == ["access-review"]
    assert len(checks) == len(gcp.CHECKS)


def test_only_read_commands_with_quiet_and_project(tmp_path):
    _, _, api = run(tmp_path)
    for cmd in api.commands:
        if cmd[1:3] == ["config", "get-value"]:
            continue
        verb = next(w for w in reversed(cmd[1:]) if w in gcp.READ_VERBS)
        assert verb in gcp.READ_VERBS
        assert "--quiet" in cmd
    assert all(PROJECT in c for c in api.commands if c[1] not in ("auth", "config"))


def test_api_refuses_write_commands():
    with pytest.raises(GcpError, match="non-read-only"):
        FakeApi({}).call(("projects",), "set-iam-policy")
    with pytest.raises(GcpError, match="non-read-only"):
        FakeApi({}).call(("services",), "enable")
    with pytest.raises(GcpError, match="non-read-only"):
        FakeApi({}).call(("compute; rm",), "list")


def test_weak_project(tmp_path):
    _, checks, _ = run(tmp_path, {
        ("projects", "get-iam-policy"): (0, {"bindings": [
            {"role": "roles/owner", "members": ["user:founder@gmail.com"]},
            {"role": "roles/editor", "members": ["serviceAccount:123-compute@developer.gserviceaccount.com"]},
            {"role": "roles/iam.serviceAccountUser", "members": ["group:devs@acme.io"]}]}),
        ("iam", "service-accounts", "keys", "list"): (0, [{"name": "k/keys/oldkey999", "validAfterTime": "2025-01-01T00:00:00Z"}]),
        ("services", "api-keys", "list"): (0, [{"displayName": "open key"}]),
        ("logging", "sinks", "list"): (0, []),
        ("monitoring", "policies", "list"): (0, []),
        ("storage", "buckets", "list"): (0, [{"name": "site", "iamConfiguration": {
            "uniformBucketLevelAccess": {"enabled": False}, "publicAccessPrevention": "inherited"}}]),
        ("storage", "buckets", "get-iam-policy"): (0, {"bindings": [{"role": "roles/storage.objectViewer",
                                                                    "members": ["allUsers"]}]}),
        ("sql", "instances", "list"): (0, [{"name": "db", "region": "us-east1", "settings": {
            "ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0"}]},
            "backupConfiguration": {"enabled": False}}}]),
        ("compute", "firewall-rules", "list"): (0, [{"name": "default-allow-ssh", "network": "n/default",
                                                     "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                                                     "allowed": [{"IPProtocol": "tcp", "ports": ["22", "3000-3400"]}]}]),
        ("compute", "networks", "list"): (0, [{"name": "default"}]),
        ("compute", "networks", "subnets", "list"): (0, [{"name": "default", "region": "r/us-east1"}]),
        ("compute", "instances", "list"): (0, [{"name": "vm1", "zone": "z/us-east1-b", "serviceAccounts": [
            {"email": "123-compute@developer.gserviceaccount.com", "scopes": [gcp.FULL_ACCESS_SCOPE]}]},
            {"name": "gke-pool-1", "zone": "z/us-east1-b", "serviceAccounts": []}]),
        ("compute", "project-info", "describe"): (0, {"commonInstanceMetadata": {"items": []}}),
    })
    status = {cid: c["status"] for cid, c in checks.items()}
    for cid in [c for c in gcp.CHECKS if c != "GC2"]:
        assert status[cid] == "fail", cid
    assert "founder@gmail.com" in checks["GC1"]["detail"]
    assert "123-compute@developer.gserviceaccount.com (roles/editor)" in checks["GC3"]["detail"]
    assert "group:devs@acme.io" in checks["GC4"]["detail"]
    assert "oldkey99" in checks["GC5"]["detail"] and "days old" in checks["GC5"]["detail"]
    assert "open key (no restrictions)" in checks["GC6"]["detail"]
    assert "DATA_READ" in checks["GC7"]["detail"]
    assert "keeps logs for 30 days" in checks["GC8"]["detail"]
    assert "site (allUsers)" in checks["GC10"]["detail"]
    assert "open to the internet (0.0.0.0/0), automated backups off, SSL not required" in checks["GC12"]["detail"]
    assert "22 SSH" in checks["GC13"]["detail"] and "3306 MySQL" in checks["GC13"]["detail"]
    assert "vm1" in checks["GC16"]["detail"] and "gke-pool-1" not in checks["GC16"]["detail"]


def test_missing_permissions_are_not_available_not_failures(tmp_path):
    denied = {k: DENIED for k in GOOD if k not in (("auth", "list"), ("projects", "describe"))}
    result, checks, _ = run(tmp_path, denied)
    assert {c["status"] for c in checks.values()} <= {"not_available"}
    assert result["findings"] == []
    assert "roles/iam.securityReviewer" in checks["GC1"]["detail"]


def test_disabled_apis_mean_nothing_to_check(tmp_path):
    off = {k: DISABLED for k in GOOD if k[0] in ("compute", "sql")}
    _, checks, _ = run(tmp_path, off)
    for cid in ("GC12", "GC13", "GC14", "GC15", "GC16", "GC17"):
        assert checks[cid]["status"] == "not_applicable", cid
        assert "isn't enabled" in checks[cid]["detail"]


def test_disabled_monitoring_fails_the_alert_check(tmp_path):
    _, checks, _ = run(tmp_path, {("monitoring", "policies", "list"): DISABLED})
    assert checks["GC9"]["status"] == "fail" and "Monitoring isn't enabled" in checks["GC9"]["detail"]


def test_log_retention_passes_with_a_long_bucket(tmp_path):
    _, checks, _ = run(tmp_path, {("logging", "sinks", "list"): (0, []),
                                  ("logging", "buckets", "list"): (0, [{"name": "x/buckets/_Default", "retentionDays": 400}])})
    assert checks["GC8"]["status"] == "pass" and "_Default (400 days)" in checks["GC8"]["detail"]


def test_expired_login_stops_with_a_clear_message(tmp_path):
    with pytest.raises(GcpError, match="gcloud auth login"):
        run(tmp_path, {("auth", "list"): (0, [])})
    with pytest.raises(GcpError, match="gcloud auth login"):
        run(tmp_path, {("projects", "describe"): err("Reauthentication failed. cannot prompt during non-interactive "
                                                     "execution.")})


def test_project_default_and_validation(tmp_path):
    result, _, _ = run(tmp_path, project=None)
    assert result["project"] == PROJECT
    with pytest.raises(GcpError, match="not a valid|Not a valid"):
        run(tmp_path / "x", project="My Project")


def test_unknown_project_is_a_clear_error(tmp_path):
    with pytest.raises(GcpError, match="Can't open project"):
        run(tmp_path, {("projects", "describe"): DENIED})


def test_evidence_files_manifest_and_history(tmp_path):
    run(tmp_path)
    folder = tmp_path / "evidence" / "gcp" / "2026-12-27"
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["project"] == PROJECT and manifest["read_only"] is True
    paths = {f["path"] for f in manifest["files"]}
    assert "raw/GC1-iam-policy.json" in paths and "summary.md" in paths
    assert any(p.startswith("raw/GC5-keys-app_acme-prod-123") for p in paths)
    rows = list(csv.DictReader((tmp_path / "evidence" / "gcp" / "history.csv").open()))
    assert len(rows) == len(gcp.CHECKS) and rows[0]["project"] == PROJECT and rows[0]["check"] == "GC1"
    assert f"project {PROJECT}" in (folder / "summary.md").read_text()


def test_finding_ids_are_stable(tmp_path):
    changes = {("compute", "networks", "list"): (0, [{"name": "default"}])}
    a, _, _ = run(tmp_path / "1", changes)
    b, _, _ = run(tmp_path / "2", changes)
    assert [f["id"] for f in a["findings"]] == [f["id"] for f in b["findings"]]
    assert any(f["title"] == "GC14: Default network removed" for f in a["findings"])
