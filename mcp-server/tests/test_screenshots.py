"""G15 screenshots: page list, date strip, manifest, login folder, and clean
errors when Playwright or its browser is missing. The browser itself is
replaced by a fake runner; the real capture is a manual test."""

import hashlib
import json
import stat
import subprocess
from pathlib import Path

import pytest
from PIL import Image

import screenshots
from test_github_evidence import REPO, Response, good_org, pr, run, HEAD


@pytest.fixture(autouse=True)
def private_home(tmp_path, monkeypatch):
    monkeypatch.setenv("AEK_HOME", str(tmp_path / "aek-home"))


@pytest.fixture
def evidence(tmp_path):
    routes = good_org()
    routes["graphql:prs"] = [pr(11, reviews=[("bob", HEAD)]), pr(12, reviews=[("bob", HEAD)])]
    result, _ = run(routes, tmp_path)
    return tmp_path / "out", Path(result["files"]["folder"])


def fake_runner(user="alice", skip=()):
    """Stands in for the browser: writes a plain PNG per page."""
    def runner(spec, timeout):
        captured, skipped = [], []
        for i, page in enumerate(spec["pages"]):
            if page["check"] in skip:
                skipped.append({"name": page["name"], "check": page["check"], "urls": page["urls"],
                                "reason": "page not found (404) or needs admin access"})
                continue
            file = Path(spec["out_dir"]) / f"{page['name']}.png"
            file.parent.mkdir(parents=True, exist_ok=True)
            Image.new("RGB", (1280, 900 + i), (255, 255, 255)).save(file)
            captured.append({"name": page["name"], "check": page["check"], "url": page["urls"][0],
                             "requested_url": page["urls"][0], "status": 200,
                             "captured_at": "2026-12-13T10:00:00Z", "file": str(file), "user": user})
        return {"user": user, "captured": captured, "skipped": skipped}
    return runner


# ---------------------------------------------------------------- pages

def test_pages_cover_each_check_and_sampled_prs(evidence):
    _, folder = evidence
    manifest = json.loads((folder / "manifest.json").read_text())
    pages = screenshots.build_pages(folder, manifest)
    names = [p["name"] for p in pages]
    assert "G1-ruleset-7" in names and "G1-branch-protection" not in names   # ruleset only, no classic
    assert {"G5-codeowners", "G9-collaborators", "G11-G12-code-security", "G14-actions-permissions",
            "G8-org-authentication-security", "G6-pr-11", "G6-pr-12"} <= set(names)
    codeowners = next(p for p in pages if p["check"] == "G5")
    assert codeowners["urls"][0] == f"https://github.com/{REPO}/blob/main/.github/CODEOWNERS"
    assert all(u.startswith("https://github.com/") for p in pages for u in p["urls"])


def test_explicit_pr_numbers_and_personal_account(tmp_path):
    routes = good_org()
    routes[f"repos/{REPO}"].body["owner"]["type"] = "User"
    run(routes, tmp_path)
    folder, manifest = screenshots.latest_evidence(str(tmp_path / "out"))
    pages = screenshots.build_pages(folder, manifest, pr_numbers=[5])
    assert [p["name"] for p in pages if p["check"] == "G6"] == ["G6-pr-5"]
    assert not any(p["check"] == "G8" for p in pages)


def test_screenshots_need_evidence_first(tmp_path):
    with pytest.raises(screenshots.ScreenshotError, match="collect_github_evidence first"):
        screenshots.capture(str(tmp_path), runner=fake_runner())


# ---------------------------------------------------------------- date strip

def test_date_strip_is_below_the_page_and_leaves_it_untouched(tmp_path):
    png = tmp_path / "page.png"
    original = Image.new("RGB", (800, 600))
    original.putdata([((x * 7) % 256, (y * 3) % 256, (x + y) % 256) for y in range(600) for x in range(800)])
    original.save(png)
    screenshots.add_date_strip(png, ["Captured 2026-12-13 10:00:00 UTC", "URL: https://github.com/a/b"])
    stamped = Image.open(png).convert("RGB")
    assert stamped.width == 800 and stamped.height > 600
    assert stamped.crop((0, 0, 800, 600)).tobytes() == original.tobytes()   # no overlap
    strip = stamped.crop((0, 600, 800, stamped.height))
    assert len(strip.getcolors(maxcolors=100000)) > 2   # text was drawn in the strip


# ---------------------------------------------------------------- capture output

def test_capture_hashes_links_and_stamps_every_screenshot(evidence):
    out, folder = evidence
    result = screenshots.capture(str(out), runner=fake_runner())
    manifest = json.loads((folder / "manifest.json").read_text())
    files = {f["path"]: f["sha256"] for f in manifest["files"]}
    pngs = sorted((folder / "screenshots").glob("*.png"))
    assert pngs and len(pngs) == len(result["captured"])
    for png in pngs:
        assert files[f"screenshots/{png.name}"] == hashlib.sha256(png.read_bytes()).hexdigest()
        assert Image.open(png).height > 900   # strip added
    # summary.md changed, and its new hash is in the manifest too
    assert files["summary.md"] == hashlib.sha256((folder / "summary.md").read_bytes()).hexdigest()
    assert manifest["screenshots"]["github_user"] == "alice"
    summary = (folder / "summary.md").read_text()
    assert "## Screenshots (G15)" in summary and "screenshots/G6-pr-11.png" in summary


def test_second_capture_replaces_the_section(evidence):
    out, folder = evidence
    screenshots.capture(str(out), runner=fake_runner())
    screenshots.capture(str(out), runner=fake_runner(skip=("G8",)))
    summary = (folder / "summary.md").read_text()
    assert summary.count("## Screenshots (G15)") == 1
    assert "not captured" in summary
    assert "## Limits" in summary   # the collector's sections are kept


def test_login_session_folder_is_owner_only_and_outside_results(evidence, tmp_path):
    out, _ = evidence
    result = screenshots.capture(str(out), runner=fake_runner())
    profile = Path(result["login_session"]["folder"])
    assert stat.S_IMODE(profile.stat().st_mode) == 0o700
    assert stat.S_IMODE(profile.parent.stat().st_mode) == 0o700
    assert out not in profile.parents
    assert "rm -rf" in result["login_session"]["delete_with"]


def test_existing_session_folder_is_tightened(tmp_path):
    loose = tmp_path / "aek-home" / "github-browser-profile"
    loose.mkdir(parents=True, mode=0o755)
    assert stat.S_IMODE(screenshots.profile_dir().stat().st_mode) == 0o700


# ---------------------------------------------------------------- missing pieces

def test_missing_browser_gives_the_install_command(monkeypatch):
    monkeypatch.setattr(screenshots.shutil, "which", lambda name: "/usr/bin/uv")
    monkeypatch.setattr(screenshots.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a, 1, stdout="", stderr="playwright._impl._errors.Error: Executable doesn't exist at /x/chrome"))
    with pytest.raises(screenshots.ScreenshotError, match="playwright install chromium"):
        screenshots.run_capture({"pages": []}, timeout=10)


def test_missing_uv_is_a_clean_error(monkeypatch):
    monkeypatch.setattr(screenshots.shutil, "which", lambda name: None)
    with pytest.raises(screenshots.ScreenshotError, match="uv is not installed"):
        screenshots.run_capture({"pages": []}, timeout=10)


def test_login_timeout_is_reported(monkeypatch):
    monkeypatch.setattr(screenshots.shutil, "which", lambda name: "/usr/bin/uv")
    monkeypatch.setattr(screenshots.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a, 4, stdout=json.dumps({"error": "login", "message": "Nobody signed in to GitHub in the browser in time."}),
        stderr=""))
    with pytest.raises(screenshots.ScreenshotError, match="signed in"):
        screenshots.run_capture({"pages": []}, timeout=10)


def test_capture_script_only_imports_stdlib_and_playwright():
    import ast
    tree = ast.parse(screenshots.CAPTURE_SCRIPT.read_text())
    roots = {(n.module if isinstance(n, ast.ImportFrom) else a.name).split(".")[0]
             for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
             for a in (n.names if isinstance(n, ast.Import) else [n])}
    assert roots == {"json", "sys", "time", "datetime", "pathlib", "playwright"}


def test_capture_script_never_clicks_or_types():
    # It only opens pages and takes screenshots: no form filling, no clicks.
    code = screenshots.CAPTURE_SCRIPT.read_text()
    for forbidden in (".click(", ".fill(", ".type(", ".press(", ".check(", ".select_option("):
        assert forbidden not in code


def test_an_older_browser_build_does_not_count_as_installed(tmp_path, monkeypatch):
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path))
    (tmp_path / "chromium-1000").mkdir()
    assert screenshots.browser_installed() is False
    (tmp_path / f"chromium-{screenshots.CHROMIUM_REVISION}").mkdir()
    assert screenshots.browser_installed() is True


@pytest.mark.network
def test_pinned_playwright_matches_the_pinned_browser_revision():
    """Catches a version bump that forgets CHROMIUM_REVISION."""
    code = ("import json, playwright, pathlib; p = pathlib.Path(playwright.__file__).parent / "
            "'driver/package/browsers.json'; print(next(b['revision'] for b in "
            "json.loads(p.read_text())['browsers'] if b['name'] == 'chromium'))")
    out = subprocess.run(["uv", "run", "--quiet", "--no-project", "--with",
                          f"playwright=={screenshots.PLAYWRIGHT_VERSION}", "python", "-c", code],
                         capture_output=True, text=True, timeout=300)
    assert out.stdout.strip() == screenshots.CHROMIUM_REVISION
