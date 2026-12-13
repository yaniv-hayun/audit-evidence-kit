"""Capture GitHub settings pages as PNG files, in a VISIBLE browser.

Run by screenshots.py as a separate process:

    uv run --no-project --with playwright==<pinned> python capture_github.py < spec.json

so Playwright is only downloaded by people who use screenshots. Only the
standard library and Playwright are imported here.

The person signs in to GitHub themselves, in the browser window (2FA
included). This script never sees, types or stores a password; the login
session lives in the profile folder it is given (created 0700 by the caller).
It only opens pages and takes screenshots: it never clicks a setting.

stdin:  {"out_dir", "profile_dir", "login_timeout", "pages": [{"name", "check", "urls": [..]}]}
stdout: one JSON object: {"user", "captured": [...], "skipped": [...]} or {"error", "message"}
"""

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

SETTLE_MS = 1500


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def user_on(page) -> str | None:
    """The signed-in GitHub user, from the page's own <meta name="user-login">."""
    try:
        value = page.evaluate("() => document.querySelector('meta[name=\"user-login\"]')?.content || ''")
    except PlaywrightError:  # page is navigating
        return None
    return value or None


def needs_person(page) -> bool:
    """GitHub is showing a sign-in or 'Confirm access' (sudo) page."""
    try:
        url = page.url
        if "/login" in url or "/sessions/" in url:
            return True
        return page.locator("form[action*='/sessions/sudo'], form[action*='/sessions/verified-device']").count() > 0
    except PlaywrightError:
        return True


def wait_for_person(context, page, deadline: float) -> str | None:
    """Poll every open tab until the person has signed in / confirmed access."""
    while time.time() < deadline:
        for p in context.pages:
            if (user := user_on(p)) and not needs_person(p):
                return user
        time.sleep(2)
    return None


def main() -> int:
    spec = json.load(sys.stdin)
    out = Path(spec["out_dir"])
    out.mkdir(parents=True, exist_ok=True)
    deadline = time.time() + int(spec.get("login_timeout", 300))
    result = {"user": None, "captured": [], "skipped": []}

    with sync_playwright() as pw:
        try:
            context = pw.chromium.launch_persistent_context(
                spec["profile_dir"], headless=False, viewport={"width": 1280, "height": 900})
        except PlaywrightError as exc:
            print(json.dumps({"error": "browser", "message": str(exc).splitlines()[0]}))
            return 3
        page = context.pages[0] if context.pages else context.new_page()
        try:
            page.goto("https://github.com/", wait_until="load", timeout=60000)
            user = user_on(page)
            if not user:
                page.goto("https://github.com/login", wait_until="load", timeout=60000)
                user = wait_for_person(context, page, deadline)
            if not user:
                print(json.dumps({"error": "login", "message": "Nobody signed in to GitHub in the browser in time."}))
                return 4
            result["user"] = user

            for item in spec["pages"]:
                captured = False
                for url in item["urls"]:
                    resp = page.goto(url, wait_until="load", timeout=60000)
                    if needs_person(page):  # sudo prompt or signed out: let the person deal with it
                        wait_for_person(context, page, max(deadline, time.time() + 120))
                        resp = page.goto(url, wait_until="load", timeout=60000)
                    status = resp.status if resp else 0
                    if status == 404 or needs_person(page):
                        continue
                    page.wait_for_timeout(SETTLE_MS)
                    file = out / f"{item['name']}.png"
                    at = utc_now()
                    page.screenshot(path=str(file), full_page=True)
                    result["captured"].append({"name": item["name"], "check": item["check"], "url": page.url,
                                               "requested_url": url, "status": status, "captured_at": at,
                                               "file": str(file), "user": user_on(page) or user})
                    captured = True
                    break
                if not captured:
                    result["skipped"].append({"name": item["name"], "check": item["check"], "urls": item["urls"],
                                              "reason": "page not found (404) or needs admin access"})
        finally:
            context.close()
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
