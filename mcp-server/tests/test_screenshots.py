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


# ---------------------------------------------------------------- Claude in Chrome

def chrome_shot(tmp_path, name, fmt="JPEG"):
    """A screenshot as Claude in Chrome saves it (JPEG by default), outside the results folder."""
    file = tmp_path / "chrome-tmp" / f"{name}.{fmt.lower()}"
    file.parent.mkdir(exist_ok=True)
    Image.new("RGB", (1512, 790), (255, 255, 255)).save(file, fmt)
    return {"name": name, "file": str(file), "captured_at": "2026-12-13T20:36:01Z"}


def test_plan_lists_the_same_pages_as_the_separate_browser(evidence):
    out, folder = evidence
    manifest = json.loads((folder / "manifest.json").read_text())
    result = screenshots.plan(str(out))
    assert result["evidence_folder"] == str(folder) and result["repository"] == REPO
    assert result["pages"] == screenshots.build_pages(folder, manifest)


def test_chrome_shots_are_stamped_hashed_and_linked_like_the_others(evidence, tmp_path):
    out, folder = evidence
    shots = [chrome_shot(tmp_path, "G9-collaborators"), chrome_shot(tmp_path, "G6-pr-11", "PNG")]
    result = screenshots.add_external(str(out), "alice", shots,
                                      [{"name": "G5-codeowners", "reason": "file not found"}])
    assert result["method"] == screenshots.METHODS["chrome"]
    assert [c["file"] for c in result["captured"]] == ["screenshots/G9-collaborators.png",
                                                       "screenshots/G6-pr-11.png"]
    manifest = json.loads((folder / "manifest.json").read_text())
    files = {f["path"]: f["sha256"] for f in manifest["files"]}
    for c in result["captured"]:
        png = folder / c["file"]
        assert Image.open(png).format == "PNG" and Image.open(png).height > 790   # converted, strip added
        assert files[c["file"]] == hashlib.sha256(png.read_bytes()).hexdigest()
    assert manifest["screenshots"]["method"] == screenshots.METHODS["chrome"]
    assert manifest["screenshots"]["not_captured"][0]["reason"] == "file not found"
    summary = (folder / "summary.md").read_text()
    assert "Claude in Chrome" in summary and "screenshots/G9-collaborators.png" in summary
    assert "not captured: file not found" in summary


def test_chrome_rejects_unknown_pages_non_github_urls_and_non_images(evidence, tmp_path):
    out, _ = evidence
    with pytest.raises(screenshots.ScreenshotError, match="Unknown page"):
        screenshots.add_external(str(out), "alice", [chrome_shot(tmp_path, "G99-nope")])
    shot = {**chrome_shot(tmp_path, "G9-collaborators"), "url": "https://evil.example/settings/access"}
    with pytest.raises(screenshots.ScreenshotError, match="github.com"):
        screenshots.add_external(str(out), "alice", [shot])
    text = tmp_path / "not-an-image.jpg"
    text.write_text("hello")
    with pytest.raises(screenshots.ScreenshotError, match="not a readable image"):
        screenshots.add_external(str(out), "alice", [{"name": "G9-collaborators", "file": str(text)}])
    with pytest.raises(screenshots.ScreenshotError, match="github_user"):
        screenshots.add_external(str(out), " ", [chrome_shot(tmp_path, "G9-collaborators")])


def test_chrome_accepts_prs_outside_the_sample(evidence, tmp_path):
    out, folder = evidence
    result = screenshots.add_external(str(out), "alice", [chrome_shot(tmp_path, "G6-pr-136")])
    assert result["captured"][0]["url"] == f"https://github.com/{REPO}/pull/136"
    assert (folder / "screenshots" / "G6-pr-136.png").exists()


def test_both_methods_record_which_one_was_used(evidence):
    out, folder = evidence
    screenshots.capture(str(out), runner=fake_runner())
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["screenshots"]["method"] == screenshots.METHODS["playwright"]


# ---------------------------------------------------------------- release fixes: size, scroll, Confirm access

def test_confirm_access_page_comes_first(evidence):
    _, folder = evidence
    manifest = json.loads((folder / "manifest.json").read_text())
    first = screenshots.build_pages(folder, manifest)[0]
    assert first["name"] == "G9-collaborators" and first["may_ask_confirm_access"] is True


def test_below_the_fold_sections_get_their_own_chrome_page(evidence):
    out, folder = evidence
    pages = {p["name"]: p for p in screenshots.plan(str(out))["pages"]}
    assert "Workflow permissions" in pages["G14-workflow-permissions"]["scroll_to"]
    assert pages["G12-secret-scanning"]["urls"] == pages["G11-G12-code-security"]["urls"]


def test_full_page_capture_skips_the_scroll_pages(evidence):
    out, _ = evidence
    seen = []
    runner = fake_runner()
    result = screenshots.capture(str(out), runner=lambda spec, timeout: (seen.extend(spec["pages"]),
                                                                          runner(spec, timeout))[1])
    assert seen and not any(p.get("scroll_to") for p in seen)
    assert "G14-actions-permissions" in {p["name"] for p in seen}
    assert len(result["captured"]) == len(seen)


def test_plan_gives_the_ready_check_and_min_width(evidence):
    out, _ = evidence
    result = screenshots.plan(str(out))
    js = result["ready_check_js"]
    assert "user-login" in js and "/sessions/sudo" in js and "Confirm access" in js
    assert "'waiting'" in js and "'ready '" in js
    assert result["min_width"] == screenshots.MIN_WIDTH


def test_small_screenshots_are_refused_and_nothing_is_saved(evidence, tmp_path):
    out, folder = evidence
    good = chrome_shot(tmp_path, "G9-collaborators")
    small = tmp_path / "chrome-tmp" / "small.jpg"
    Image.new("RGB", (470, 231), (255, 255, 255)).save(small, "JPEG")
    before = (folder / "manifest.json").read_text()
    with pytest.raises(screenshots.ScreenshotError, match=r"G6-pr-11 \(470x231\).*without `scale`"):
        screenshots.add_external(str(out), "alice", [good, {"name": "G6-pr-11", "file": str(small)}])
    assert not (folder / "screenshots").exists()
    assert (folder / "manifest.json").read_text() == before


# ---------------------------------------------------------------- 5 PR screenshots by default

def test_spread_picks_evenly_and_keeps_both_ends():
    items = list(range(100, 125))   # a 25-PR sample
    assert screenshots.spread(items, 5) == [100, 106, 112, 118, 124]
    assert screenshots.spread(items, 0) == []
    assert screenshots.spread(items, 1) == [112]
    assert screenshots.spread([1, 2], 5) == [1, 2]


def test_only_five_sampled_prs_are_screenshotted_by_default(evidence, monkeypatch):
    out, folder = evidence
    monkeypatch.setattr(screenshots, "sampled_prs", lambda f: list(range(100, 125)))
    prs = lambda pages: [p["name"] for p in pages if p["check"] == "G6"]
    assert prs(screenshots.plan(str(out))["pages"]) == [f"G6-pr-{n}" for n in (100, 106, 112, 118, 124)]
    assert len(prs(screenshots.plan(str(out), pr_screenshots=25)["pages"])) == 25
    assert prs(screenshots.plan(str(out), pr_screenshots=0)["pages"]) == []
    assert prs(screenshots.plan(str(out), pr_numbers=[7])["pages"]) == ["G6-pr-7"]   # explicit list wins
    seen = []
    runner = fake_runner()
    screenshots.capture(str(out), runner=lambda spec, timeout: (seen.extend(spec["pages"]), runner(spec, timeout))[1])
    assert len(prs(seen)) == 5
