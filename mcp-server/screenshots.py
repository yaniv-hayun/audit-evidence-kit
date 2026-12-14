"""G15: dated screenshots of the GitHub settings pages behind each check.

The API JSON from collect_github_evidence stays the main proof (exact and
hash-verifiable). Screenshots are an extra that auditors often ask for.

- capture_github.py opens a VISIBLE browser; the person signs in to GitHub
  themselves. Playwright runs in its own process via `uv run --with`, so it is
  only downloaded by people who use this.
- A date strip is added BELOW each screenshot, never over the page.
- Every PNG's SHA-256 goes into the evidence folder's manifest.json, and
  summary.md links each check to its screenshot.
- Images are only ever real captures: nothing is drawn from API data to look
  like a GitHub page.
"""

import csv
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

import github_evidence

PLAYWRIGHT_VERSION = "1.65.2"
CHROMIUM_REVISION = "1255"   # the browser build that PLAYWRIGHT_VERSION needs: update both together
INSTALL_BROWSER = f"uvx --from playwright=={PLAYWRIGHT_VERSION} playwright install chromium"
CAPTURE_SCRIPT = Path(__file__).resolve().parent / "capture_github.py"
SECTION = "## Screenshots (G15)"
# Narrower than this, GitHub's settings text is unreadable: an auditor can't use it.
# (Claude in Chrome saves a scaled-down copy when `scale` is passed with save_to_disk.)
MIN_WIDTH = 1000

# Run in a page by Claude in Chrome to tell whether GitHub is waiting for the person
# (sign-in or 'Confirm access'): returns "waiting", or "ready <login>". Same test as
# capture_github.needs_person, plus the page title, since Confirm access keeps the page URL.
READY_CHECK_JS = (
    "(() => { const user = document.querySelector('meta[name=\"user-login\"]')?.content || ''; "
    "const blocked = !!document.querySelector(\"form[action*='/sessions/sudo'], "
    "form[action*='/sessions/verified-device']\") || /^\\/(login|sessions\\/)/.test(location.pathname) || "
    "document.title.startsWith('Confirm access') || document.title.startsWith('Sign in'); "
    "return blocked || !user ? 'waiting' : 'ready ' + user; })()"
)


class ScreenshotError(RuntimeError):
    pass


# ---------------------------------------------------------------- login session folder

def profile_dir() -> Path:
    """Where the browser keeps the GitHub login, so later runs don't ask again.
    Owner-only (0700) and never inside the results folder."""
    base = Path(os.environ.get("AEK_HOME", Path.home() / ".audit-evidence-kit"))
    path = base / "github-browser-profile"
    for p in (base, path):
        p.mkdir(mode=0o700, exist_ok=True)
        os.chmod(p, 0o700)   # also tighten a folder that already existed
    return path


def browser_installed() -> bool:
    """Is the Chromium build our pinned Playwright needs in the shared cache?
    An older build (from another Playwright version) doesn't count."""
    env = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    candidates = [Path(env)] if env else [Path.home() / "Library/Caches/ms-playwright",
                                          Path.home() / ".cache/ms-playwright"]
    return any((c / f"chromium-{CHROMIUM_REVISION}").is_dir() for c in candidates)


# ---------------------------------------------------------------- which pages

def latest_evidence(results_dir: str) -> tuple[Path, dict]:
    base = Path(results_dir).expanduser().resolve() / "evidence" / "github"
    found = []
    for m in base.glob("*/manifest.json"):
        try:
            found.append((json.loads(m.read_text()), m.parent))
        except (OSError, json.JSONDecodeError):
            continue
    if not found:
        raise ScreenshotError(f"No GitHub evidence in {base}. Run collect_github_evidence first: screenshots "
                              "are added to its evidence folder.")
    manifest, folder = max(found, key=lambda x: x[0].get("collected_at", ""))
    return folder, manifest


def read_raw(folder: Path, name: str) -> dict | None:
    try:
        return json.loads((folder / "raw" / f"{name}.json").read_text())
    except (OSError, json.JSONDecodeError):
        return None


def sampled_prs(folder: Path) -> list[int]:
    try:
        with (folder / "pr-sample.csv").open(encoding="utf-8") as fh:
            return [int(r["number"]) for r in csv.DictReader(fh)]
    except (OSError, ValueError, KeyError):
        return []


PR_SCREENSHOTS = 5   # pr-sample.csv and the API JSON prove every sampled PR; a few images are enough to show it


def spread(items: list, k: int) -> list:
    """k items spread evenly over the list (first and last included), in order."""
    if k <= 0:
        return []
    if k >= len(items):
        return list(items)
    if k == 1:
        return [items[len(items) // 2]]
    return [items[round(i * (len(items) - 1) / (k - 1))] for i in range(k)]


def build_pages(folder: Path, manifest: dict, pr_numbers: list[int] | None = None,
                pr_screenshots: int = PR_SCREENSHOTS) -> list[dict]:
    repo, branch = manifest["repository"], manifest.get("default_branch", "main")
    site = f"https://github.com/{repo}"
    # First: GitHub asks for 'Confirm access' (sudo) on this page, so the person
    # deals with it once at the start, not in the middle of the run.
    pages = [{"check": "G9", "name": "G9-collaborators", "urls": [f"{site}/settings/access"],
              "may_ask_confirm_access": True}]

    # G1-G4, G17: each ruleset's own page (link from the API), else classic protection
    for raw_file in sorted((folder / "raw").glob("G17-ruleset-*.json")):
        body = (read_raw(folder, raw_file.stem) or {}).get("body") or {}
        href = ((body.get("_links") or {}).get("html") or {}).get("href")
        rid = raw_file.stem.removeprefix("G17-ruleset-")
        pages.append({"check": "G1", "name": f"G1-ruleset-{rid}", "urls": [href or f"{site}/rules/{rid}"]})
    classic = read_raw(folder, "G1-classic-protection") or {}
    if classic.get("status") == 200 or not any(p["check"] == "G1" for p in pages):
        pages.append({"check": "G1", "name": "G1-branch-protection", "urls": [f"{site}/settings/branches"]})

    pages += [
        {"check": "G5", "name": "G5-codeowners", "urls": [f"{site}/blob/{branch}/{p}" for p in
                                                          (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")]},
        {"check": "G11", "name": "G11-G12-code-security", "urls": [f"{site}/settings/security_analysis"]},
        # The proof for these sits below the fold of the page above. A full-page capture
        # (separate browser) already shows it; Claude in Chrome scrolls to the first
        # heading found and takes a second screenshot.
        {"check": "G12", "name": "G12-secret-scanning", "urls": [f"{site}/settings/security_analysis"],
         "scroll_to": ["Secret Protection", "Push protection", "Secret scanning"]},
        {"check": "G14", "name": "G14-actions-permissions", "urls": [f"{site}/settings/actions"]},
        {"check": "G14", "name": "G14-workflow-permissions", "urls": [f"{site}/settings/actions"],
         "scroll_to": ["Workflow permissions"]},
    ]
    repo_info = (read_raw(folder, "repository") or {}).get("body") or {}
    if (repo_info.get("owner") or {}).get("type") == "Organization":
        org = repo.split("/")[0]
        pages.append({"check": "G8", "name": "G8-org-authentication-security",
                      "urls": [f"https://github.com/organizations/{org}/settings/security"]})
    for n in (pr_numbers if pr_numbers is not None else spread(sampled_prs(folder), pr_screenshots)):
        pages.append({"check": "G6", "name": f"G6-pr-{int(n)}", "urls": [f"{site}/pull/{int(n)}"]})
    return pages


# ---------------------------------------------------------------- the date strip

def font(size: int):
    try:
        return ImageFont.load_default(size=size)
    except TypeError:  # very old Pillow
        return ImageFont.load_default()


def add_date_strip(png: Path, lines: list[str]) -> None:
    """Add a strip with the capture details BELOW the screenshot. The page
    pixels are copied unchanged, so nothing on the page is covered."""
    with Image.open(png) as img:
        page = img.convert("RGB")
    size = max(14, page.width // 80)
    pad, gap = size, size // 2
    strip_h = pad * 2 + len(lines) * size + (len(lines) - 1) * gap
    out = Image.new("RGB", (page.width, page.height + strip_h), (245, 246, 248))
    out.paste(page, (0, 0))
    draw = ImageDraw.Draw(out)
    draw.line([(0, page.height), (page.width, page.height)], fill=(31, 35, 40), width=2)
    f = font(size)
    y = page.height + pad
    for line in lines:
        draw.text((pad, y), line, fill=(31, 35, 40), font=f)
        y += size + gap
    out.save(png, "PNG")


# ---------------------------------------------------------------- capture

def run_capture(spec: dict, timeout: int) -> dict:
    uv = shutil.which("uv")
    if not uv:
        raise ScreenshotError("uv is not installed (needed to fetch Playwright). Install it with: brew install uv")
    try:
        proc = subprocess.run([uv, "run", "--quiet", "--no-project", "--with", f"playwright=={PLAYWRIGHT_VERSION}",
                               "python", str(CAPTURE_SCRIPT)], input=json.dumps(spec),
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise ScreenshotError("The screenshot browser didn't finish in time.") from exc
    last = (proc.stdout.strip().splitlines() or [""])[-1]
    try:
        data = json.loads(last)
    except json.JSONDecodeError:
        err = proc.stderr.strip()
        if "Executable doesn't exist" in err or "playwright install" in err:
            raise ScreenshotError(f"The Playwright browser is not installed. Install it with: {INSTALL_BROWSER}")
        raise ScreenshotError(f"Screenshot capture failed: {err[-500:] or 'no output'}")
    if "error" in data:
        if data["error"] == "browser":
            raise ScreenshotError(f"Can't start the browser ({data['message']}). If it isn't installed: "
                                  f"{INSTALL_BROWSER}")
        raise ScreenshotError(data["message"])
    return data


def capture(results_dir: str, pr_numbers: list[int] | None = None, login_timeout: int = 300,
            runner=run_capture, pr_screenshots: int = PR_SCREENSHOTS) -> dict:
    folder, manifest = latest_evidence(results_dir)
    # Full-page captures already include the scrolled-to sections: no duplicate images.
    pages = [p for p in build_pages(folder, manifest, pr_numbers, pr_screenshots) if not p.get("scroll_to")]
    shots = folder / "screenshots"
    profile = profile_dir()
    spec = {"out_dir": str(shots), "profile_dir": str(profile), "login_timeout": login_timeout, "pages": pages}
    data = runner(spec, timeout=login_timeout + 90 * len(pages) + 120)
    result = record(folder, manifest, data, METHODS["playwright"])
    result["login_session"] = {"folder": str(profile), "permissions": "0700", "delete_with": f"rm -rf '{profile}'"}
    return result


# Shown in the date strip, summary.md and manifest.json, so the auditor knows how each image was taken.
METHODS = {
    "playwright": "Real browser capture by audit-evidence-kit (G15), separate browser.",
    "chrome": "Real browser capture with Claude in Chrome (G15), in the user's own Chrome.",
}


def record(folder: Path, manifest: dict, data: dict, method: str) -> dict:
    """Stamp, link and hash the captured screenshots. Shared by both ways of taking them."""
    for c in data["captured"]:
        add_date_strip(Path(c["file"]), [
            f"Captured {c['captured_at'].replace('T', ' ').replace('Z', ' UTC')}  ·  GitHub user: {c['user']}  ·  "
            f"repository: {manifest['repository']}",
            f"URL: {c['url']}",
            f"{method} SHA-256 in manifest.json.",
        ])
    data = {**data, "method": method}
    update_summary(folder, data)
    update_manifest(folder, manifest, data)
    return {
        "evidence_folder": str(folder),
        "github_user": data["user"],
        "method": method,
        "captured": [{"check": c["check"], "file": str(Path(c["file"]).relative_to(folder)), "url": c["url"],
                      "captured_at": c["captured_at"]} for c in data["captured"]],
        "skipped": [{"check": s["check"], "page": s["name"], "reason": s["reason"]} for s in data["skipped"]],
    }


# ---------------------------------------------------------------- Claude in Chrome

def plan(results_dir: str, pr_numbers: list[int] | None = None, pr_screenshots: int = PR_SCREENSHOTS) -> dict:
    """The pages to capture when Claude takes the screenshots in the user's own
    Chrome (Claude in Chrome), plus where the evidence folder is."""
    folder, manifest = latest_evidence(results_dir)
    return {"evidence_folder": str(folder), "repository": manifest["repository"],
            "pages": build_pages(folder, manifest, pr_numbers, pr_screenshots),
            "ready_check_js": READY_CHECK_JS,
            "min_width": MIN_WIDTH}


def add_external(results_dir: str, github_user: str, shots: list[dict], skipped: list[dict] | None = None) -> dict:
    """Bring screenshots taken in the user's own Chrome into the evidence
    folder: each must be a page from plan() and a real image file. They are
    copied (as PNG) into screenshots/, then stamped, linked and hashed like
    the separate-browser captures."""
    folder, manifest = latest_evidence(results_dir)
    pages = {p["name"]: p for p in build_pages(folder, manifest, pr_numbers=_pr_numbers_in(shots, skipped))}
    if not github_user.strip():
        raise ScreenshotError("github_user is required: the GitHub user shown as signed in on the pages.")
    _check_sizes(shots)   # before anything is written, so a retake starts clean
    out = folder / "screenshots"
    out.mkdir(exist_ok=True)
    captured = []
    for s in shots:
        page = pages.get(s.get("name", ""))
        if not page:
            raise ScreenshotError(f"Unknown page '{s.get('name')}': use the names from plan_github_screenshots.")
        url = s.get("url") or page["urls"][0]
        if not url.startswith("https://github.com/"):
            raise ScreenshotError(f"{page['name']}: the URL must be a github.com page, got {url}")
        src = Path(s["file"]).expanduser()
        try:
            with Image.open(src) as img:
                img.load()
                dest = out / f"{page['name']}.png"
                img.convert("RGB").save(dest, "PNG")
        except (OSError, KeyError) as exc:
            raise ScreenshotError(f"{page['name']}: {src} is not a readable image ({exc})") from exc
        captured.append({"name": page["name"], "check": page["check"], "url": url, "file": str(dest),
                         "captured_at": s.get("captured_at") or utc_now(), "user": github_user})
    not_taken = [{"name": k["name"], "check": pages.get(k["name"], {}).get("check", "?"),
                  "urls": pages.get(k["name"], {}).get("urls", ["—"]), "reason": k.get("reason", "not captured")}
                 for k in (skipped or [])]
    return record(folder, manifest, {"user": github_user, "captured": captured, "skipped": not_taken},
                  METHODS["chrome"])


def _check_sizes(shots: list[dict]) -> None:
    """Refuse the whole batch if any screenshot is too small to read, naming every one."""
    small = []
    for s in shots:
        try:
            with Image.open(Path(s["file"]).expanduser()) as img:
                if img.width < MIN_WIDTH:
                    small.append(f"{s.get('name')} ({img.width}x{img.height})")
        except (OSError, KeyError):
            continue   # reported as 'not a readable image' below
    if small:
        raise ScreenshotError(
            f"Too small to read (under {MIN_WIDTH}px wide): {', '.join(small)}. Retake them at full size: "
            "take the screenshot without `scale` (Claude in Chrome saves the scaled copy), then call this "
            "again with all the shots. Nothing was saved.")


def _pr_numbers_in(shots: list[dict], skipped: list[dict] | None) -> list[int] | None:
    """PR pages named G6-pr-<n> are allowed even if the caller chose other PRs than the sample."""
    nums = [int(n["name"].removeprefix("G6-pr-")) for n in [*shots, *(skipped or [])]
            if str(n.get("name", "")).startswith("G6-pr-") and n["name"].removeprefix("G6-pr-").isdigit()]
    return nums or None


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def update_summary(folder: Path, data: dict) -> None:
    path = folder / "summary.md"
    text = path.read_text().split(f"\n{SECTION}")[0].rstrip("\n")
    lines = ["", "", SECTION, "",
             f"Real pages, captured in a browser signed in as `{data['user']}`; the date strip is below each page.",
             f"Method: {data.get('method', METHODS['playwright'])}",
             "", "| Check | Screenshot | Page | Captured (UTC) |", "|---|---|---|---|"]
    for c in data["captured"]:
        rel = f"screenshots/{Path(c['file']).name}"
        lines.append(f"| {c['check']} | [{Path(c['file']).name}]({rel}) | {c['url']} | {c['captured_at']} |")
    for s in data["skipped"]:
        lines.append(f"| {s['check']} | not captured: {s['reason']} | {s['urls'][0]} | — |")
    path.write_text(text + "\n".join(lines) + "\n")


def update_manifest(folder: Path, manifest: dict, data: dict) -> None:
    files = sorted(p for p in folder.rglob("*") if p.is_file() and p.name != "manifest.json")
    manifest["files"] = [{"path": str(p.relative_to(folder)), "sha256": github_evidence.sha256(p),
                          "bytes": p.stat().st_size} for p in files]
    manifest["screenshots"] = {
        "github_user": data["user"],
        "pages": [{"check": c["check"], "file": f"screenshots/{Path(c['file']).name}", "url": c["url"],
                   "captured_at": c["captured_at"]} for c in data["captured"]],
        "not_captured": [{"check": s["check"], "urls": s["urls"], "reason": s["reason"]} for s in data["skipped"]],
        "method": data.get("method", METHODS["playwright"]),
        "note": "Real browser captures; the date strip is added below the page, never over it.",
    }
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2))
