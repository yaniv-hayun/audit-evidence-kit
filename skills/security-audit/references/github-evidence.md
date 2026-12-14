# GitHub evidence

Collects proof from GitHub that change-management and access controls are in
place and **worked during the audit period**: what a SOC 2 Type II auditor
asks for. Read-only: it never changes a GitHub setting.

## 1. Check the gh login
`check_setup` (called at the start) reports `ready.github_evidence`. If it is
false, show the user the matching `next_steps` line (for example
`gh auth login`, or `gh auth refresh -h github.com -s read:org`) and suggest
they run it with `! <command>` in the prompt. Continue once it's fixed.

## 2. Collect
Call `collect_github_evidence` with:
- `path`: the project folder (the repository is found from its git remote;
  if the user named another repository, pass `repo="owner/name"`);
- `results_dir`: the absolute results folder chosen at the start;
- `period_days`: 90 unless the user gave an audit period (e.g. 180 or 365);
- `sample_size`: 25 (auditors usually sample 25 changes).

If it returns an error about the repository, tell the user what it says (no
git remote on GitHub, not logged in, no access) and skip this part.

## 2b. Screenshots (optional)
Auditors often ask for a dated screenshot of each settings page; the API JSON
stays the main proof. Both methods below produce the same evidence: PNGs in
`screenshots/` with a date strip, SHA-256 hashes in `manifest.json`, links in
`summary.md`, and the method recorded on each image.

Ask the user with AskUserQuestion: **How should I take dated screenshots of
the GitHub settings pages?**
- **No screenshots, the API evidence is enough (Recommended for a first run)**
- **New browser window**: the plugin opens its own browser; you sign in to
  GitHub once and it captures every page by itself. Needs a one-time
  ~150 MB browser download.
- **My Chrome, with Claude in Chrome**: Claude uses your own Chrome, where
  you're probably already signed in, and captures the pages one by one.
  Needs the Claude in Chrome extension.

Offer the Chrome option only if the `mcp__claude-in-chrome__*` tools are
available in this session; otherwise say in one line that it needs the
Claude in Chrome extension, and offer the other two.

### New browser window
- If `check_setup` showed `ready.github_screenshots` false, give the user the
  `optional` install command and wait until they've run it.
- Tell them first: a browser window will open; they sign in to GitHub
  themselves (2FA included) within 5 minutes; the tool never sees their
  password; the login is kept in a private folder for next time.
- Call `capture_github_screenshots` with the results folder.
- In the report, say which pages were captured, list `skipped` pages with
  their reason, and give the `login_session` folder and how to delete it.

### My Chrome, with Claude in Chrome
1. Call `plan_github_screenshots` with the results folder. It returns the
   pages (`name`, `check`, `urls`).
2. Start the browser session as Claude in Chrome requires (tab context; if
   several browsers are connected, ask the user which one). Work in a new tab.
3. Open the first page. If GitHub shows a sign-in page, or "Confirm access"
   (passkey, 2FA or password), **stop and ask the user to complete it
   themselves**, then continue. Never type a password or code, and never
   click the passkey or approve button for them.
4. Read the signed-in GitHub login from the page header or the
   `user-login` meta tag; that is `github_user`.
5. For each page: navigate, wait for it to finish loading, and take a
   screenshot with `save_to_disk: true` at full scale. Note the UTC time. If a
   page has several `urls` (CODEOWNERS), try them in order and keep the
   first that isn't a 404; if all are 404, list the page as skipped
   ("file not found"). If a page needs admin access or returns 404, list it
   as skipped with the reason. Only open and screenshot pages: never click a
   setting, button or toggle.
6. Call `add_github_screenshots` with `github_user`, one `shots` entry per
   captured page (`name`, the saved `file`, the `url` actually shown,
   `captured_at`), and the `skipped` list.
7. Close the tabs you opened. In the report, say which pages were captured
   with Claude in Chrome, and list the skipped pages with their reasons.

## 3. Export failed checks
Pass the returned `findings` (unchanged, keep each `id`) to `export_findings`
with `kind: "control-failures"`, the same ticketing system and `output_dir`.
If `findings` is empty, still call it with an empty list: that saves the run
for the next comparison.

## 4. Since last run
Call `compare_runs(results_dir, kind="control-failures")` and use its
`summary` line.

## 5. Write the report
Save `github-evidence-report.md` in the results folder:

```
# GitHub Evidence Report — <repository> — <YYYY-MM-DD>

**Collected:** <collected_at> by <gh_user> · **Period:** last <period_days> days
**Evidence folder:** <files.folder> (raw API responses, SHA-256 manifest, screenshots if taken)

## Summary
<n> pass · <n> fail · <n> to review · <n> n/a
Since last run: <compare_runs summary>

| # | Check | Result | SOC 2 | ISO 27001 | Ticket ID |
|---|---|---|---|---|---|
(one row per check, ticket ID for failed checks from export_findings)

## Failed controls
For each failed check: what was found (detail), why it matters, the fix.

## Rule bypasses to explain (G16)
The table from summary.md. Ask the user for a one-line reason per bypass, or
leave the Reason column for them to fill in. Say that a written monthly
review of bypasses is itself evidence.

## Access review (G9)
Admins, people with write access, outside collaborators. Ask the user to
confirm each person still needs their access.

## Limitations
The `limits` list, plus every `notes` line.
```

If `solo_maintainer` is true, put this near the top, in plain words: with one
maintainer independent review isn't possible, so G6/G7 fail for that reason;
list the compensating controls (required CI checks, monthly written bypass
review, second reviewer once a second engineer joins). Don't present G6/G7 as
negligence.

## 6. Monthly runs (offer, never set up automatically)
Type II needs the controls to hold over the whole period, and GitHub only
shows current settings: `evidence/github/history.csv` is the proof that they
held, month after month. Tell the user to run this again monthly. Offer the
monthly GitHub Actions workflow (see "Monthly workflow template" below); only
create it if they say yes.

## Mapping
Each check carries its own SOC 2 and ISO 27001:2022 controls; use them as
returned. Issue type `control-failure`.

## Monthly workflow template
Only if the user agreed in step 6. Copy `references/github-evidence-workflow.yml`
unchanged to `.github/workflows/github-evidence.yml` in their repository (show
it to them first), then tell them to:
1. Create a fine-grained personal access token for that repository with
   **read-only** access to Administration, Contents, Metadata, Pull requests,
   Dependabot alerts and Code scanning alerts.
2. Save it as the repository secret `AEK_EVIDENCE_TOKEN`
   (Settings > Secrets and variables > Actions).
3. Run it once from the Actions tab to check it works.
4. Each month, download the `github-evidence-*` artifact into
   `audit-results/evidence/github/` before it expires (90 days). Those folders
   are the month-by-month proof for the Type II period. Each artifact has its own
   one-run `history.csv`: when the user asks, append its rows to the local
   `audit-results/evidence/github/history.csv`.

The workflow only reads: it has `contents: read`, commits nothing and doesn't
run the code scanners (scan results need Claude's triage, so run the security
scan from Claude Code).
