"""The evidence index: which files answer each auditor request, what is open."""

import csv
import json

import pytest

import evidence_index

COLLECTED = "2026-12-14T10:15:17Z"


def github_run(root, results, screenshots=True, extra_runs=()):
    """A minimal evidence/github/<date>/ folder, as collect_github_evidence writes it."""
    folder = root / "evidence" / "github" / "2026-12-14"
    (folder / "raw").mkdir(parents=True)
    files = []
    for cid in results:
        (folder / "raw" / f"{cid}-data.json").write_text("{}")
        files.append({"path": f"raw/{cid}-data.json", "sha256": "x", "bytes": 2})
    (folder / "pr-sample.csv").write_text("pr\n")
    files.append({"path": "pr-sample.csv", "sha256": "x", "bytes": 3})
    manifest = {"repository": "acme-io/acme-api", "collected_at": COLLECTED, "files": files}
    if screenshots:
        manifest["screenshots"] = {"pages": [{"check": "G1", "file": "screenshots/G1-branch-protection.png",
                                              "captured_at": "2026-12-14T10:22:01Z"}]}
    (folder / "manifest.json").write_text(json.dumps(manifest))
    with (root / "evidence" / "github" / "history.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["collected_at", "repository", "check", "title", "status", "detail", "evidence_folder"])
        for when in extra_runs:
            w.writerow([when, "acme-io/acme-api", "G1", "Default branch is protected", "pass", "", "old"])
        for cid, (status, detail) in results.items():
            w.writerow([COLLECTED, "acme-io/acme-api", cid, f"title {cid}", status, detail, "2026-12-14"])


def write_rows(path, header, rows):
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


def by_id(root):
    with (root / "evidence-index.csv").open(newline="", encoding="utf-8-sig") as fh:
        return {r["Request ID"]: r for r in csv.DictReader(fh)}


def test_empty_folder_lists_every_request_as_not_collected(tmp_path):
    out = evidence_index.build(str(tmp_path))
    assert out["requests"] == len(evidence_index.REQUESTS)
    assert out["status_counts"]["Not collected"] == len(evidence_index.REQUESTS)
    assert out["github_runs"] == 0
    md = (tmp_path / "evidence-index.md").read_text()
    assert "GitHub evidence:** not collected yet" in md and "AWS evidence:** not collected yet" in md


def test_failed_github_check_is_open_with_its_files_and_screenshot(tmp_path):
    github_run(tmp_path, {"G1": ("fail", "No ruleset applies to 'main'."), "G2": ("pass", "")})
    evidence_index.build(str(tmp_path))
    r17 = by_id(tmp_path)["R17"]
    assert r17["Status"] == "Open items"
    assert "GitHub G1 failed: No ruleset applies to 'main'." in r17["Open Items"]
    assert "evidence/github/2026-12-14/raw/G1-data.json" in r17["Evidence"]
    assert "evidence/github/2026-12-14/screenshots/G1-branch-protection.png" in r17["Evidence"]
    assert "GitHub G2 (title G2): pass" in r17["Evidence"]


def test_pr_sample_is_evidence_for_production_changes(tmp_path):
    github_run(tmp_path, {"G6": ("pass", ""), "G7": ("pass", "")})
    evidence_index.build(str(tmp_path))
    r18 = by_id(tmp_path)["R18"]
    assert "evidence/github/2026-12-14/pr-sample.csv" in r18["Evidence"]
    assert r18["Status"] == "Partly collected"       # deployment records still come from the company


def test_not_applicable_results_are_not_evidence(tmp_path):
    github_run(tmp_path, {"G8": ("not_applicable", "personal account")})
    evidence_index.build(str(tmp_path))
    r11 = by_id(tmp_path)["R11"]
    assert "G8 (title G8): n/a" in r11["Evidence"]
    assert r11["Status"] == "Not collected"


def test_warn_is_an_open_item_to_review(tmp_path):
    github_run(tmp_path, {"G18": ("warn", "1 unknown author")})
    evidence_index.build(str(tmp_path))
    assert "GitHub G18 to review: 1 unknown author" in by_id(tmp_path)["R10"]["Open Items"]


def test_long_details_are_shortened(tmp_path):
    github_run(tmp_path, {"G6": ("fail", "x" * 500)})
    evidence_index.build(str(tmp_path))
    item = by_id(tmp_path)["R18"]["Open Items"]
    assert item.endswith("…") and len(item) < 220


def test_policies_templates_and_gaps(tmp_path):
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "04-access-control-policy.docx").write_bytes(b"")
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "access-review.docx").write_bytes(b"")
    write_rows(tmp_path / "readiness-gaps.csv", ["Finding ID", "Severity", "Title", "SOC 2", "Status"],
               [["AEK-1", "Medium", "Access reviewed yearly", "CC6.2, CC6.3", "Open"],
                ["AEK-2", "Low", "Already fixed", "CC6.2", "Fixed"]])
    evidence_index.build(str(tmp_path))
    rows = by_id(tmp_path)
    assert rows["R09"]["Documents"] == "policies/04-access-control-policy.docx"
    assert "templates/access-review.docx (template: fill it in)" in rows["R10"]["Documents"]
    assert rows["R10"]["Readiness Gaps"] == "AEK-1 [Medium] Access reviewed yearly"   # fixed gap left out
    assert rows["R10"]["Open Items"] == ""
    assert rows["R10"]["Status"] == "Open items"
    assert rows["R24"]["Status"] == "Not collected"


def test_documents_only_request_without_manual_part_is_collected(tmp_path):
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "04-access-control-policy.docx").write_bytes(b"")
    evidence_index.build(str(tmp_path))
    assert by_id(tmp_path)["R09"]["Status"] == "Collected"


def test_scan_findings_and_report(tmp_path):
    (tmp_path / "security-audit-report.md").write_text("# report")
    write_rows(tmp_path / "security-findings.csv", ["Finding ID", "Severity", "Title", "Issue Type", "Status"],
               [["AEK-s1", "High", "Key in git history", "secret-in-git-history", "Open"],
                ["AEK-s2", "Medium", "SQL injection", "injection", "Open"]])
    evidence_index.build(str(tmp_path))
    rows = by_id(tmp_path)
    assert "security-audit-report.md" in rows["R07"]["Evidence"]
    assert "AEK-s1" in rows["R07"]["Open Items"] and "AEK-s2" in rows["R07"]["Open Items"]
    assert "AEK-s1" in rows["R12"]["Open Items"] and "AEK-s2" not in rows["R12"]["Open Items"]


def test_github_runs_over_time_are_reported(tmp_path):
    github_run(tmp_path, {"G1": ("pass", "")}, extra_runs=("2026-10-14T10:00:00Z", "2026-11-14T10:00:00Z"))
    out = evidence_index.build(str(tmp_path))
    assert out["github_runs"] == 3
    md = (tmp_path / "evidence-index.md").read_text()
    assert "3 run(s) from 2026-10-14 to 2026-12-14" in md
    assert "evidence/github/history.csv (3 GitHub run(s))" in by_id(tmp_path)["R25"]["Evidence"]


def test_csv_cells_cannot_become_formulas(tmp_path):
    write_rows(tmp_path / "readiness-gaps.csv", ["Finding ID", "Severity", "Title", "SOC 2", "Status"],
               [["=HYPERLINK(\"x\")", "High", "t", "CC6.2", "Open"]])
    evidence_index.build(str(tmp_path))
    assert by_id(tmp_path)["R14"]["Readiness Gaps"].startswith("'=")


def test_missing_folder_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="Not a folder"):
        evidence_index.build(str(tmp_path / "nope"))


def test_aws_evidence_is_mapped(tmp_path):
    folder = tmp_path / "evidence" / "aws" / "2026-12-15"
    (folder / "raw").mkdir(parents=True)
    (folder / "raw" / "A1-account-summary.json").write_text("{}")
    (folder / "manifest.json").write_text(json.dumps({"account": "123456789012", "collected_at": COLLECTED,
                                                      "files": [{"path": "raw/A1-account-summary.json"}]}))
    write_rows(tmp_path / "evidence" / "aws" / "history.csv",
               ["collected_at", "account", "check", "title", "status", "detail", "evidence_folder"],
               [[COLLECTED, "123456789012", "A1", "Root account has MFA", "pass", "", "2026-12-15"],
                [COLLECTED, "123456789012", "A16", "No admin ports open", "fail", "sg-1 open: 22 SSH", "2026-12-15"]])
    out = evidence_index.build(str(tmp_path))
    rows = by_id(tmp_path)
    assert "AWS A1 (Root account has MFA): pass" in rows["R11"]["Evidence"]
    assert "evidence/aws/2026-12-15/raw/A1-account-summary.json" in rows["R11"]["Evidence"]
    assert rows["R26"]["Open Items"] == "AWS A16 failed: sg-1 open: 22 SSH"
    assert out["aws_runs"] == 1
    assert "AWS evidence:** account 123456789012, 1 run(s) on 2026-12-14" in (tmp_path / "evidence-index.md").read_text()


def test_gcp_evidence_is_mapped_and_not_mistaken_for_github(tmp_path):
    folder = tmp_path / "evidence" / "gcp" / "2026-12-27"
    (folder / "raw").mkdir(parents=True)
    (folder / "raw" / "GC1-iam-policy.json").write_text("{}")
    (folder / "manifest.json").write_text(json.dumps({"project": "acme-prod", "collected_at": COLLECTED,
                                                      "files": [{"path": "raw/GC1-iam-policy.json"}]}))
    write_rows(tmp_path / "evidence" / "gcp" / "history.csv",
               ["collected_at", "project", "check", "title", "status", "detail", "evidence_folder"],
               [[COLLECTED, "acme-prod", "GC1", "No personal Gmail accounts have access", "pass", "", "2026-12-27"],
                [COLLECTED, "acme-prod", "GC13", "No admin ports open", "fail", "allow-ssh: 22 SSH", "2026-12-27"]])
    out = evidence_index.build(str(tmp_path))
    rows = by_id(tmp_path)
    assert "Google Cloud GC1 (No personal Gmail accounts have access): pass" in rows["R10"]["Evidence"]
    assert "evidence/gcp/2026-12-27/raw/GC1-iam-policy.json" in rows["R10"]["Evidence"]
    assert rows["R26"]["Open Items"] == "Google Cloud GC13 failed: allow-ssh: 22 SSH"
    assert out["gcp_runs"] == 1 and out["github_runs"] == 0
    md = (tmp_path / "evidence-index.md").read_text()
    assert "Google Cloud evidence:** project acme-prod, 1 run(s)" in md
    assert "GitHub evidence:** not collected yet" in md


def test_check_prefixes():
    assert evidence_index.source_of("GC12") == ("gcp", "Google Cloud")
    assert evidence_index.source_of("G12") == ("github", "GitHub")
    assert evidence_index.source_of("A12") == ("aws", "AWS")
