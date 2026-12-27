# Console screenshots for AWS and Google Cloud (optional)

Auditors often ask for a dated screenshot of the console page behind each
check; the CLI responses in `raw/` stay the main proof. Screenshots are taken
by you, in the user's **own Chrome** with Claude in Chrome, where they are
already signed in to the console (their SSO and MFA, never yours).

Offer this only if the `mcp__claude-in-chrome__*` tools are available in this
session; otherwise say in one line that it needs the Claude in Chrome
extension, and skip it.

Ask with AskUserQuestion (once per cloud, or once for both if both ran):
**Should I take dated screenshots of the <AWS / Google Cloud> console pages?**
- **No, the CLI evidence is enough (Recommended for a first run)**
- **Yes, in my Chrome**: say they must be signed in to the console for the
  same account / project, and that you will only open pages and take
  screenshots, never click a setting.

## Steps
1. Call `plan_cloud_screenshots` with the results folder and `cloud`
   (`"aws"` or `"gcp"`). It returns the pages in order (`name`, `check`,
   `urls`, `shows`), the `scope` (account and region, or project),
   `ready_check_js` and `min_width`. Checks that were n/a in the evidence run
   have no page.
2. Start the browser session as Claude in Chrome requires (tab context; if
   several browsers are connected, ask the user which one). Work in a new tab.
3. **Sign-in, without stopping the run.** Open the first page and run
   `ready_check_js` in it. If it returns `waiting`:
   - Tell the user in one line, and don't end your turn: *"The <AWS / Google
     Cloud> console wants you to sign in in the Chrome tab I opened. Please do
     it there; I'll continue automatically."*
   - Poll: one `browser_batch` of `computer wait` 5 s + `ready_check_js`,
     repeated until it returns `ready`. Then open the first page again and
     continue. Never type a password or code, never pick an account or role
     for them, and never click an approve button.
   - If it is still `waiting` after 5 minutes, stop and ask the user whether
     to keep waiting or skip the screenshots.
   Run `ready_check_js` again after each navigation.
4. **Check it's the right account or project** before the first screenshot:
   - AWS: read the page text for the account ID shown in `scope` (the account
     menu in the top bar shows it). If the console shows a different account,
     stop and tell the user: screenshots of another account are not evidence.
   - Google Cloud: the project picker must show the project in `scope` (the
     URLs already carry `?project=`).
   Note who the console shows as signed in (IAM user or role, or the Google
   account): that is `signed_in_as`.
5. For each page: navigate, wait for the table or settings to finish loading
   (spinners gone), and take a screenshot with `save_to_disk: true` and **no
   `scale`** (a scaled screenshot is saved scaled, and `add_cloud_screenshots`
   refuses anything under `min_width` px). Note the UTC time and the URL
   actually shown. If the page shows an access-denied message, list it as
   skipped with that reason. Only open and screenshot pages: never click a
   setting, button, toggle or "Enable API".
6. Call `add_cloud_screenshots` with `cloud`, `signed_in_as`, one `shots`
   entry per captured page (`name`, the saved `file`, `url`, `captured_at`),
   and the `skipped` list. If it refuses some images as too small, retake
   those pages at full size and call it again with all shots. If it refuses
   a URL (another project, not a console page), fix that page and call again.
7. Close the tabs you opened. In the cloud's report, add a **Screenshots**
   line: which pages were captured with Claude in Chrome, and the skipped
   pages with their reasons.

The evidence index (built at the end of the run) links each screenshot to the
auditor requests it answers.
