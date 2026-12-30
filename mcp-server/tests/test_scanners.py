"""Scanner tests. The known answers for examples/vulnerable-app turn the count
checks we used to do by hand (13 -> 8 dependencies, 13 -> 11 trivy results...)
into regression tests."""

from collections import Counter

import scanners
from conftest import APP, FAKE_KEY, needs_scanners


# ---------------------------------------------------------------- known answers

@needs_scanners
def test_all_scanners_ran_without_errors(full_scan):
    assert full_scan["errors"] == {}
    assert all(v != "not installed" for v in full_scan["scanners"].values())


@needs_scanners
def test_every_planted_category_is_found(full_scan):
    types = Counter(f["issue_type"] for f in full_scan["findings"])
    for expected in ("hardcoded-secret", "secret-in-git-history", "injection", "unsafe-deserialization",
                     "weak-crypto", "sensitive-data-in-logs", "insecure-defaults",
                     "vulnerable-dependency", "license-risk", "iac-misconfiguration"):
        assert types[expected] >= 1, f"missing {expected}: {dict(types)}"


@needs_scanners
def test_no_unclassified_findings(full_scan):
    others = [f for f in full_scan["findings"] if f["issue_type"] == "other"]
    assert not others, others


@needs_scanners
def test_all_vulnerable_packages_survive_dedupe(full_scan):
    # Regression: line=None used to merge every package into one finding.
    # certifi is left out: nothing caps its version, so the scanner may resolve
    # it to a release with no known CVEs. The others are pinned or capped by requests.
    pkgs = {f["evidence"].split("==")[0] for f in full_scan["findings"] if f["issue_type"] == "vulnerable-dependency"}
    assert {"flask", "requests", "urllib3", "idna"} <= pkgs


@needs_scanners
def test_all_trivy_rules_survive_dedupe(full_scan):
    # Regression: three Terraform rules on line 1 used to collapse into one.
    trivy = [f for f in full_scan["findings"] if "trivy" in f["scanner"]]
    assert len(trivy) >= 13


@needs_scanners
def test_secret_found_by_two_scanners_is_one_finding(full_scan):
    secrets = [f for f in full_scan["findings"] if f["issue_type"] == "hardcoded-secret"]
    assert len(secrets) == 1
    assert "gitleaks" in secrets[0]["scanner"] and "semgrep" in secrets[0]["scanner"]


@needs_scanners
def test_full_secret_never_appears_anywhere(full_scan):
    import json
    assert FAKE_KEY not in json.dumps(full_scan)


@needs_scanners
def test_ids_are_unique_and_stable(full_scan):
    import server
    ids = [f["id"] for f in full_scan["findings"]]
    assert len(ids) == len(set(ids))
    again = [f["id"] for f in server.run_all_scans(str(APP))["findings"]]
    assert sorted(ids) == sorted(again)


@needs_scanners
def test_scan_report_has_evidence_metadata(full_scan):
    assert full_scan["scanned_at"].endswith("+00:00")
    assert set(full_scan["scanners"]) == {"gitleaks", "semgrep", "osv-scanner", "trivy"}
    s = full_scan["summary"]
    assert s["total"] == s["high"] + s["medium"] + s["low"] == len(full_scan["findings"])


# ---------------------------------------------------------------- edge cases

@needs_scanners
def test_empty_folder_gives_no_findings_and_no_errors(tmp_path):
    import server
    result = server.run_all_scans(str(tmp_path))
    assert result["findings"] == []
    assert result["errors"] == {}


def test_history_scan_outside_git_returns_nothing(tmp_path):
    assert scanners.run_gitleaks_history(str(tmp_path)) == []


@needs_scanners
def test_history_scan_handles_spaces_and_scopes_to_folder(git_repo):
    # Regression: --log-opts broke on folder names with spaces.
    repo, git = git_repo
    (repo / "my folder").mkdir()
    (repo / "my folder" / "app.py").write_text(f'KEY = "{FAKE_KEY}"\n')
    (repo / "other.py").write_text('KEY = "sk_live_OTHERxxxxxxxxxxxxxxxxxx99"\n')
    git("add", ".")
    git("commit", "-qm", "add secrets")
    found = scanners.run_gitleaks_history(str(repo / "my folder"))
    assert [f["file"] for f in found] == ["app.py"]          # other.py is outside the folder
    assert FAKE_KEY not in found[0]["evidence"]


def test_missing_folder_is_rejected():
    import pytest
    with pytest.raises(ValueError):
        scanners.resolve_root("/definitely/not/here")


# ---------------------------------------------------------------- unit tests

def test_mask_never_shows_short_secrets_in_full():
    for secret in ["abcd", "pass", "a1b2c3d4", FAKE_KEY]:
        masked = scanners.mask(secret)
        assert masked != secret and secret not in masked
        assert len(masked) - masked.count("*") <= 4


def test_mask_secret_lines_masks_other_findings_on_the_same_line():
    findings = [
        {"file": "a.py", "line": 3, "issue_type": "hardcoded-secret", "evidence": "sk_l****"},
        {"file": "a.py", "line": 3, "issue_type": "insecure-defaults", "evidence": f'debug("{FAKE_KEY}")'},
        {"file": "a.py", "line": 9, "issue_type": "injection", "evidence": "db.execute(q)"},
    ]
    out = scanners.mask_secret_lines(findings)
    assert FAKE_KEY not in out[1]["evidence"]
    assert out[2]["evidence"] == "db.execute(q)"   # other lines untouched


def test_dedupe_merges_scanners_but_keeps_distinct_rules():
    base = {"file": "main.tf", "line": 1, "issue_type": "iac-misconfiguration", "evidence": "resource"}
    findings = [{**base, "scanner": "trivy", "rule": "AWS-0089"},
                {**base, "scanner": "trivy", "rule": "AWS-0090"},
                {**base, "scanner": "semgrep", "rule": "s3-logging"}]
    out = scanners.dedupe(findings)
    assert len(out) == 2
    assert out[0]["scanner"] == "trivy+semgrep"


def test_dedupe_keeps_lineless_findings_apart_by_evidence():
    base = {"file": "requirements.txt", "line": None, "issue_type": "vulnerable-dependency", "scanner": "osv-scanner", "rule": "x"}
    out = scanners.dedupe([{**base, "evidence": "flask==0.12"}, {**base, "evidence": "requests==2.19"}])
    assert len(out) == 2


def test_fingerprint_ignores_line_numbers_and_whitespace():
    a = scanners.fingerprint("injection", "app.py", "sqli", "db.execute( q )")
    b = scanners.fingerprint("injection", "app.py", "sqli", "db.execute(  q  )")
    assert a == b and a.startswith("AEK-")
    assert a != scanners.fingerprint("injection", "other.py", "sqli", "db.execute( q )")


def test_license_classification():
    raw = {"results": [{"source": {"path": "/x/requirements.txt"}, "packages": [
        {"package": {"name": "cffi", "version": "1"}, "licenses": ["MIT-0"]},        # permissive (was a false positive)
        {"package": {"name": "pillow", "version": "1"}, "licenses": ["MIT-CMU"]},    # permissive (was a false positive)
        {"package": {"name": "lgpl-lib", "version": "1"}, "licenses": ["LGPL-3.0"]},
        {"package": {"name": "gpl-lib", "version": "1"}, "licenses": ["GPL-3.0-only"]},
        {"package": {"name": "odd1", "version": "1"}, "licenses": ["non-standard"]},
        {"package": {"name": "odd2", "version": "1"}, "licenses": []},
    ]}]}
    from pathlib import Path
    out = {f["rule"]: f for f in scanners.license_findings(raw, Path("/x"))}
    assert set(out) == {"license:LGPL-3.0", "license:GPL-3.0-only", "license:unknown"}
    assert out["license:LGPL-3.0"]["severity"] == "low"          # LGPL is weak copyleft, not GPL
    assert out["license:GPL-3.0-only"]["severity"] == "medium"
    assert "2 packages" in out["license:unknown"]["message"]     # grouped into one finding


def test_classify_uses_cwe_then_keywords():
    assert scanners.classify("x", ["CWE-89: SQL Injection"]) == "injection"
    assert scanners.classify("python.lang.security.audit.md5-used", []) == "weak-crypto"
    assert scanners.classify("dockerfile.missing-user", []) == "iac-misconfiguration"
    assert scanners.classify("something-unknown", []) == "other"
