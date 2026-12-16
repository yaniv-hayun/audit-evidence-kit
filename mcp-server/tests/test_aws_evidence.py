"""AWS evidence collector, against a fake AWS CLI: no real account is touched."""

import base64
import csv
import json
from datetime import datetime, timezone

import pytest

import aws_evidence as aws
from aws_evidence import Api, AwsError

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)
HEADER = ["user", "arn", "user_creation_time", "password_enabled", "password_last_used", "mfa_active",
          "access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date",
          "access_key_2_active", "access_key_2_last_rotated", "access_key_2_last_used_date"]


def report(*rows):
    lines = [",".join(HEADER)] + [",".join(r) for r in rows]
    return {"Content": base64.b64encode("\n".join(lines).encode()).decode(), "GeneratedTime": "2026-12-15T00:00:00Z"}


ROOT = ["<root_account>", "arn:root", "2020-01-01T00:00:00Z", "not_supported", "2026-12-01T00:00:00Z", "true",
        "false", "N/A", "N/A", "false", "N/A", "N/A"]
ALICE = ["alice", "arn:alice", "2024-01-01T00:00:00Z", "true", "2026-12-10T00:00:00Z", "true",
         "true", "2026-06-01T00:00:00Z", "2026-12-14T00:00:00Z", "false", "N/A", "N/A"]
BOB = ["bob", "arn:bob", "2023-01-01T00:00:00Z", "true", "2025-01-01T00:00:00Z", "false",
       "true", "2023-01-01T00:00:00Z", "2025-02-01T00:00:00Z", "false", "N/A", "N/A"]

GOOD = {
    ("sts", "get-caller-identity"): (0, {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/auditor"}),
    ("iam", "get-account-summary"): (0, {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}}),
    ("iam", "generate-credential-report"): (0, {"State": "COMPLETE"}),
    ("iam", "get-credential-report"): (0, report(ROOT, ALICE)),
    ("iam", "get-account-password-policy"): (0, {"PasswordPolicy": {"MinimumPasswordLength": 14}}),
    ("iam", "list-users"): (0, {"Users": [{"UserName": "alice"}]}),
    ("iam", "list-attached-user-policies"): (0, {"AttachedPolicies": [{"PolicyArn": aws.ADMIN_POLICY}]}),
    ("iam", "list-groups-for-user"): (0, {"Groups": []}),
    ("cloudtrail", "describe-trails"): (0, {"trailList": [{"Name": "main", "TrailARN": "arn:trail", "HomeRegion":
                                                           "us-east-1", "IsMultiRegionTrail": True,
                                                           "LogFileValidationEnabled": True}]}),
    ("cloudtrail", "get-trail-status"): (0, {"IsLogging": True}),
    ("guardduty", "list-detectors"): (0, {"DetectorIds": ["d1"]}),
    ("guardduty", "get-detector"): (0, {"Status": "ENABLED"}),
    ("configservice", "describe-configuration-recorder-status"): (0, {"ConfigurationRecordersStatus": [{"recording": True}]}),
    ("s3control", "get-public-access-block"): (0, {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}),
    ("s3api", "list-buckets"): (0, {"Buckets": [{"Name": "logs"}]}),
    ("ec2", "get-ebs-encryption-by-default"): (0, {"EbsEncryptionByDefault": True}),
    ("rds", "describe-db-instances"): (0, {"DBInstances": [{"DBInstanceIdentifier": "prod", "StorageEncrypted": True,
                                                           "PubliclyAccessible": False, "BackupRetentionPeriod": 7}]}),
    ("ec2", "describe-security-groups"): (0, {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "web", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}),
    ("backup", "list-backup-plans"): (0, {"BackupPlansList": [{"BackupPlanName": "daily"}]}),
}


def err(code):
    return (254, f"An error occurred ({code}) when calling the X operation: nope")


class FakeApi(Api):
    def __init__(self, responses, **kw):
        super().__init__(profile="test", **kw)
        self.responses = responses
        self.commands = []

    def _run(self, cmd):
        self.commands.append(cmd)
        if cmd[1] == "configure":
            return 0, "us-east-1\n", ""
        out = self.responses.get((cmd[1], cmd[2]), err("AccessDenied"))
        if isinstance(out[1], str):
            return out[0], "", out[1]
        return out[0], json.dumps(out[1]), ""


def run(tmp_path, changes=None, regions=None):
    api = FakeApi({**GOOD, **(changes or {})})
    result = aws.collect(str(tmp_path), api=api, now=NOW, wait_seconds=0, regions=regions)
    return result, {c["id"]: c for c in result["checks"]}, api


def test_well_configured_account_passes(tmp_path):
    result, checks, _ = run(tmp_path)
    assert {cid: c["status"] for cid, c in checks.items() if c["status"] != "pass"} == {"A6": "info"}
    assert "AdministratorAccess: alice" in checks["A6"]["detail"]
    assert result["regions"] == ["us-east-1"]
    assert [f["issue_type"] for f in result["findings"]] == ["access-review"]   # confirm admins


def test_only_read_calls_are_made(tmp_path):
    _, _, api = run(tmp_path)
    ops = {(c[1], c[2]) for c in api.commands if c[1] != "configure"}
    assert all(aws.READ_ONLY.match(op) or (svc, op) in aws.ALLOWED for svc, op in ops)
    assert all("--profile" in c and "test" in c for c in api.commands)


def test_api_refuses_write_calls():
    with pytest.raises(AwsError, match="non-read-only"):
        FakeApi({}).call("s3api", "put-public-access-block")
    with pytest.raises(AwsError, match="non-read-only"):
        FakeApi({}).call("iam", "delete-user")


def test_weak_account(tmp_path):
    _, checks, _ = run(tmp_path, {
        ("iam", "get-account-summary"): (0, {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}}),
        ("iam", "get-credential-report"): (0, report(ROOT, ALICE, BOB)),
        ("iam", "get-account-password-policy"): err("NoSuchEntity"),
        ("cloudtrail", "describe-trails"): (0, {"trailList": []}),
        ("guardduty", "list-detectors"): (0, {"DetectorIds": []}),
        ("s3control", "get-public-access-block"): err("NoSuchPublicAccessBlockConfiguration"),
        ("ec2", "get-ebs-encryption-by-default"): (0, {"EbsEncryptionByDefault": False}),
        ("rds", "describe-db-instances"): (0, {"DBInstances": [{"DBInstanceIdentifier": "db", "StorageEncrypted": False,
                                                               "PubliclyAccessible": True, "BackupRetentionPeriod": 1}]}),
        ("ec2", "describe-security-groups"): (0, {"SecurityGroups": [{"GroupId": "sg-9", "GroupName": "open",
            "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}]}),
        ("backup", "list-backup-plans"): (0, {"BackupPlansList": []}),
    })
    status = {cid: c["status"] for cid, c in checks.items()}
    for cid in ("A1", "A2", "A3", "A4", "A5", "A8", "A10", "A12", "A14", "A15", "A16"):
        assert status[cid] == "fail", cid
    assert status["A9"] == "not_applicable" and status["A7"] == "warn" and status["A17"] == "warn"
    assert "bob" in checks["A3"]["detail"] and "alice" not in checks["A3"]["detail"]
    assert "bob key 1" in checks["A4"]["detail"]
    assert "not encrypted, publicly accessible, backups kept 1 days" in checks["A15"]["detail"]
    assert "sg-9" in checks["A16"]["detail"] and "22 SSH" in checks["A16"]["detail"]
    assert "bob" in checks["A7"]["detail"]


def test_public_bucket_found_when_account_block_is_off(tmp_path):
    _, checks, _ = run(tmp_path, {
        ("s3control", "get-public-access-block"): err("NoSuchPublicAccessBlockConfiguration"),
        ("s3api", "list-buckets"): (0, {"Buckets": [{"Name": "site"}, {"Name": "private"}]}),
        ("s3api", "get-bucket-location"): (0, {"LocationConstraint": None}),
        ("s3api", "get-public-access-block"): err("NoSuchPublicAccessBlockConfiguration"),
        ("s3api", "get-bucket-policy-status"): (0, {"PolicyStatus": {"IsPublic": True}}),
    })
    assert checks["A13"]["status"] == "fail" and "site (bucket policy)" in checks["A13"]["detail"]


def test_missing_permissions_are_not_available_not_failures(tmp_path):
    denied = {k: err("AccessDenied") for k in GOOD if k[0] != "sts"}
    result, checks, _ = run(tmp_path, denied)
    assert {c["status"] for c in checks.values()} <= {"not_available"}
    assert result["findings"] == []
    assert "SecurityAudit" in checks["A1"]["detail"]


def test_expired_login_stops_with_a_clear_message(tmp_path):
    with pytest.raises(AwsError, match="expired"):
        run(tmp_path, {("sts", "get-caller-identity"): (255, "An error occurred (ExpiredToken): token has expired")})


def test_regions(tmp_path):
    result, checks, api = run(tmp_path, {
        ("ec2", "get-ebs-encryption-by-default"): (0, {"EbsEncryptionByDefault": False})}, regions=["eu-west-1", "us-east-1"])
    assert result["regions"] == ["eu-west-1", "us-east-1"]
    assert checks["A14"]["detail"] == "Not on in: eu-west-1, us-east-1."


def test_evidence_files_manifest_and_history(tmp_path):
    result, _, _ = run(tmp_path)
    folder = tmp_path / "evidence" / "aws" / "2026-12-15"
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["account"] == "123456789012" and manifest["read_only"] is True
    paths = {f["path"] for f in manifest["files"]}
    assert "raw/A1-account-summary.json" in paths and "summary.md" in paths
    report_file = json.loads((folder / "raw" / "A3-credential-report.json").read_text())
    assert report_file["csv"].startswith("user,arn")                 # decoded, readable by an auditor
    rows = list(csv.DictReader((tmp_path / "evidence" / "aws" / "history.csv").open()))
    assert len(rows) == len(aws.CHECKS) and rows[0]["account"] == "123456789012"
    assert "account 123456789012" in (folder / "summary.md").read_text()


def test_finding_ids_are_stable(tmp_path):
    changes = {("iam", "get-account-password-policy"): err("NoSuchEntity")}
    a, _, _ = run(tmp_path / "1", changes)
    b, _, _ = run(tmp_path / "2", changes)
    assert [f["id"] for f in a["findings"]] == [f["id"] for f in b["findings"]]
    assert any(f["title"] == "A5: Strong IAM password policy" for f in a["findings"])
