"""AWS and Google Cloud console screenshots: planning, checks before saving, stamping and hashing."""

import csv
import json

import pytest
from PIL import Image

import cloud_screenshots as cs
import evidence_index
from screenshots import ScreenshotError

COLLECTED = "2026-12-27T10:00:00Z"


def evidence(root, cloud, statuses, **manifest):
    folder = root / "evidence" / cloud / "2026-12-27"
    (folder / "raw").mkdir(parents=True)
    (folder / "summary.md").write_text(f"# {cloud} evidence\n")
    (folder / "manifest.json").write_text(json.dumps({"collected_at": COLLECTED, "files": [], **manifest}))
    with (root / "evidence" / cloud / "history.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["collected_at", "scope", "check", "title", "status", "detail", "evidence_folder"])
        for cid, st in statuses.items():
            w.writerow([COLLECTED, "x", cid, f"title {cid}", st, "", "2026-12-27"])
    return folder


def png(path, width=1400, height=900):
    Image.new("RGB", (width, height), (255, 255, 255)).save(path)
    return str(path)


def gcp_folder(tmp_path, **statuses):
    base = {c: "pass" for c in ("GC1", "GC5", "GC6", "GC7", "GC8", "GC9", "GC10", "GC12", "GC13", "GC14",
                                "GC16", "GC17")}
    return evidence(tmp_path, "gcp", {**base, **statuses}, project="acme-prod")


def test_plan_lists_console_pages_for_the_evidence_project(tmp_path):
    gcp_folder(tmp_path, GC12="not_applicable", GC16="not_available")
    out = cs.plan(str(tmp_path), "gcp")
    names = [p["name"] for p in out["pages"]]
    assert names[0] == "GC1-iam" and "GC8-log-router" in names and "GC8-log-storage" in names
    assert "GC12-cloud-sql" not in names and "GC16-vm-instances" not in names     # n/a in this run
    assert all("project=acme-prod" in p["urls"][0] for p in out["pages"])
    assert out["scope"] == "Google Cloud project acme-prod" and out["min_width"] == 1000
    assert out["ready_check_js"] == cs.READY_CHECK_JS["gcp"]


def test_aws_pages_use_the_evidence_region(tmp_path):
    evidence(tmp_path, "aws", {"A1": "pass", "A8": "fail", "A15": "not_applicable"}, account="123456789012",
             regions=["eu-west-1"])
    pages = {p["name"]: p for p in cs.plan(str(tmp_path), "aws")["pages"]}
    assert set(pages) == {"A1-iam-dashboard", "A8-cloudtrail-trails"}
    assert pages["A8-cloudtrail-trails"]["urls"][0].startswith("https://eu-west-1.console.aws.amazon.com/cloudtrail/")


def test_no_evidence_yet_is_a_clear_error(tmp_path):
    with pytest.raises(ScreenshotError, match="Run collect_gcp_evidence first"):
        cs.plan(str(tmp_path), "gcp")
    with pytest.raises(ScreenshotError, match="'aws' or 'gcp'"):
        cs.plan(str(tmp_path), "azure")


def test_screenshots_are_stamped_hashed_and_linked(tmp_path):
    folder = gcp_folder(tmp_path)
    shot = png(tmp_path / "shot.png")
    out = cs.add_external(str(tmp_path), "gcp", "dana@acme.io", [
        {"name": "GC1-iam", "file": shot, "url": "https://console.cloud.google.com/iam-admin/iam?project=acme-prod",
         "captured_at": "2026-12-27T10:05:00Z"}], skipped=[{"name": "GC9-alerting-policies", "reason": "no access"}])
    dest = folder / "screenshots" / "GC1-iam.png"
    with Image.open(dest) as img:
        assert img.height > 900                                         # date strip added below the page
    manifest = json.loads((folder / "manifest.json").read_text())
    entry = next(f for f in manifest["files"] if f["path"] == "screenshots/GC1-iam.png")
    assert len(entry["sha256"]) == 64
    assert manifest["screenshots"]["pages"][0]["check"] == "GC1"
    assert manifest["screenshots"]["not_captured"][0]["reason"] == "no access"
    summary = (folder / "summary.md").read_text()
    assert "[GC1-iam.png](screenshots/GC1-iam.png)" in summary and "not captured: no access" in summary
    assert out["captured"][0]["file"] == "screenshots/GC1-iam.png"


def test_the_evidence_index_links_the_screenshots(tmp_path):
    gcp_folder(tmp_path)
    cs.add_external(str(tmp_path), "gcp", "dana@acme.io", [{"name": "GC1-iam", "file": png(tmp_path / "s.png")}])
    evidence_index.build(str(tmp_path))
    with (tmp_path / "evidence-index.csv").open(newline="", encoding="utf-8-sig") as fh:
        rows = {r["Request ID"]: r for r in csv.DictReader(fh)}
    assert "evidence/gcp/2026-12-27/screenshots/GC1-iam.png (screenshot" in rows["R10"]["Evidence"]


@pytest.mark.parametrize("cloud,name,url,why", [
    ("gcp", "GC1-iam", "https://console.cloud.google.com/iam-admin/iam?project=other-proj", "project other-proj"),
    ("gcp", "GC1-iam", "https://evil.example.com/iam?project=acme-prod", "Google Cloud console page"),
    ("aws", "A1-iam-dashboard", "https://console.aws.amazon.com.evil.io/iam", "AWS console page"),
    ("aws", "A1-iam-dashboard", "http://console.aws.amazon.com/iam/home", "https"),
])
def test_wrong_pages_are_refused_and_nothing_is_saved(tmp_path, cloud, name, url, why):
    folder = gcp_folder(tmp_path) if cloud == "gcp" else \
        evidence(tmp_path, "aws", {"A1": "pass"}, account="123456789012", regions=["us-east-1"])
    with pytest.raises(ScreenshotError, match=why):
        cs.add_external(str(tmp_path), cloud, "someone", [{"name": name, "file": png(tmp_path / "x.png"), "url": url}])
    assert not (folder / "screenshots").exists()


def test_small_or_unknown_screenshots_are_refused(tmp_path):
    folder = gcp_folder(tmp_path)
    with pytest.raises(ScreenshotError, match="Too small"):
        cs.add_external(str(tmp_path), "gcp", "dana", [{"name": "GC1-iam", "file": png(tmp_path / "s.png", 470, 300)}])
    with pytest.raises(ScreenshotError, match="Unknown page"):
        cs.add_external(str(tmp_path), "gcp", "dana", [{"name": "G1-branch-protection", "file": png(tmp_path / "t.png")}])
    with pytest.raises(ScreenshotError, match="signed_in_as"):
        cs.add_external(str(tmp_path), "gcp", " ", [])
    assert not (folder / "screenshots").exists()
