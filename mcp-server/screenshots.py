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
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

import github_evidence

PLAYWRIGHT_VERSION = "1.65.2"
CHROMIUM_REVISION = "1255"   # the browser build that PLAYWRIGHT_VERSION needs: update both together
INSTALL_BROWSER = f"uvx --from playwright=={PLAYWRIGHT_VERSION} playwright install chromium"
CAPTURE_SCRIPT = Path(__file__).resolve().parent / "capture_github.py"
SECTION = "## Screenshots (G15)"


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


def build_pages(folder: Path, manifest: dict, pr_numbers: list[int] | None = None) -> list[dict]:
    repo, branch = manifest["repository"], manifest.get("default_branch", "main")
    site = f"https://github.com/{repo}"
    pages = []

    # G1-G4, G17: each ruleset's own page (link from the API), else classic protection
    for raw_file in sorted((folder / "raw").glob("G17-ruleset-*.json")):
        body = (read_raw(folder, raw_file.stem) or {}).get("body") or {}
        href = ((body.get("_links") or {}).get("html") or {}).get("href")
        rid = raw_file.stem.removeprefix("G17-ruleset-")
        pages.append({"check": "G1", "name": f"G1-ruleset-{rid}", "urls": [href or f"{site}/rules/{rid}"]})
    classic = read_raw(folder, "G1-classic-protection") or {}
    if classic.get("status") == 200 or not pages:
        pages.append({"check": "G1", "name": "G1-branch-protection", "urls": [f"{site}/settings/branches"]})

    pages += [
        {"check": "G5", "name": "G5-codeowners", "urls": [f"{site}/blob/{branch}/{p}" for p in
                                                          (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")]},
        {"check": "G9", "name": "G9-collaborators", "urls": [f"{site}/settings/access"]},
        {"check": "G11", "name": "G11-G12-code-security", "urls": [f"{site}/settings/security_analysis"]},
        {"check": "G14", "name": "G14-actions-permissions", "urls": [f"{site}/settings/actions"]},
    ]
    repo_info = (read_raw(folder, "repository") or {}).get("body") or {}
    if (repo_info.get("owner") or {}).get("type") == "Organization":
        org = repo.split("/")[0]
        pages.append({"check": "G8", "name": "G8-org-authentication-security",
                      "urls": [f"https://github.com/organizations/{org}/settings/security"]})
    for n in (pr_numbers if pr_numbers is not None else sampled_prs(folder)):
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
            runner=run_capture) -> dict:
    folder, manifest = latest_evidence(results_dir)
    pages = build_pages(folder, manifest, pr_numbers)
    shots = folder / "screenshots"
    profile = profile_dir()
    spec = {"out_dir": str(shots), "profile_dir": str(profile), "login_timeout": login_timeout, "pages": pages}
    data = runner(spec, timeout=login_timeout + 90 * len(pages) + 120)

    for c in data["captured"]:
        add_date_strip(Path(c["file"]), [
            f"Captured {c['captured_at'].replace('T', ' ').replace('Z', ' UTC')}  ·  GitHub user: {c['user']}  ·  "
            f"repository: {manifest['repository']}",
            f"URL: {c['url']}",
            "Real browser capture by audit-evidence-kit (G15). SHA-256 in manifest.json.",
        ])
    update_summary(folder, data)
    update_manifest(folder, manifest, data)
    return {
        "evidence_folder": str(folder),
        "github_user": data["user"],
        "captured": [{"check": c["check"], "file": str(Path(c["file"]).relative_to(folder)), "url": c["url"],
                      "captured_at": c["captured_at"]} for c in data["captured"]],
        "skipped": [{"check": s["check"], "page": s["name"], "reason": s["reason"]} for s in data["skipped"]],
        "login_session": {"folder": str(profile), "permissions": "0700",
                          "delete_with": f"rm -rf '{profile}'"},
    }


def update_summary(folder: Path, data: dict) -> None:
    path = folder / "summary.md"
    text = path.read_text().split(f"\n{SECTION}")[0].rstrip("\n")
    lines = ["", "", SECTION, "",
             f"Real pages, captured in a browser signed in as `{data['user']}`; the date strip is below each page.",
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
        "note": "Real browser captures; the date strip is added below the page, never over it.",
    }
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2))
