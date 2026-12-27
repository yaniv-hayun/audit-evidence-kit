# audit-evidence-kit

[![tests](https://github.com/yaniv-hayun/audit-evidence-kit/actions/workflows/tests.yml/badge.svg)](https://github.com/yaniv-hayun/audit-evidence-kit/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/yaniv-hayun-audit-evidence-kit-9tmpu6?v=162fe87135740b698f23a51f91e9030c)](https://m8ven.ai/mcp/yaniv-hayun-audit-evidence-kit-9tmpu6?s=readme)

**The free, local SOC 2 starter kit: from readiness to evidence.**

A Claude Code plugin that collects **SOC 2 / ISO 27001 evidence from GitHub**
(branch protection, PR approvals, direct pushes, 2FA, Dependabot, secret
scanning, rule bypasses), **AWS** (root and user MFA, access keys,
CloudTrail, GuardDuty, public S3, encryption, open ports, backups) and **Google
Cloud** (IAM owners, service account keys, audit logs, public buckets, Cloud
SQL, firewall rules), assesses your readiness, writes branded policies,
and audits your code for security vulnerabilities, all mapped to **SOC 2 and
ISO 27001:2022 controls**.

**Free. No signup, no account, nothing sent to us.** The scanners run on your
machine, and Claude reviews the code under your existing Claude agreement.
There is no server, no telemetry, and no new vendor to approve.
[Exactly what leaves your machine](#privacy-what-leaves-your-machine).

It doesn't just ask Claude to "look for bugs". It runs real open-source
scanners, has Claude verify every finding by reading the code, and records
what was confirmed, merged, or dropped, and why.

```
scanners (fast, noisy)            Claude (judgment)                 report
──────────────────────────        ─────────────────────────         ──────────────────────────
gitleaks    → secrets + history   confirm / merge / drop each lead  findings + severity
semgrep     → code bugs      ──►  find what scanners miss:     ──►  SOC 2 + ISO 27001 controls
osv-scanner → CVEs + licenses     missing auth, CORS, logic         fixes with code
trivy       → Docker / IaC                                          dropped leads + reasons
```

See a full sample report: [examples/vulnerable-app/audit-results/security-audit-report.md](examples/vulnerable-app/audit-results/security-audit-report.md)

## What a finding looks like

```markdown
### 4. Unsafe YAML deserialization in `/import` — Severity: High
- **Location:** examples/vulnerable-app/app.py:52
- **Source:** semgrep, rule `insecure-deserialization`
- **Evidence:** `yaml.load(request.data, Loader=yaml.Loader)`
- **Why it matters:** `yaml.Loader` can construct arbitrary Python objects,
  so a crafted POST body gives unauthenticated remote code execution.
- **Fix:** `yaml.safe_load(request.data)`
- **Controls:**
  - SOC 2 CC7.1: Detects configuration changes and new vulnerabilities
  - ISO 27001 A.8.28: Secure coding
```

## Install

**1. Prerequisites:** [Claude Code](https://claude.com/claude-code), plus
`uv` and the four scanners. For GitHub evidence, also the
[GitHub CLI](https://cli.github.com) (`gh`), logged in with `gh auth login`.

macOS, or Linux with [Homebrew](https://brew.sh):
```bash
brew install uv gitleaks semgrep osv-scanner trivy gh
```

Linux without Homebrew:
```bash
curl -LsSf https://astral.sh/uv/install.sh | sh   # uv
pipx install semgrep                              # semgrep (keep it out of other Python environments)
```
then install `gitleaks`, `osv-scanner` and `trivy` from their release pages
([gitleaks](https://github.com/gitleaks/gitleaks/releases),
[osv-scanner](https://github.com/google/osv-scanner/releases),
[trivy](https://trivy.dev/latest/getting-started/installation/)) and put them
on your `PATH`.

Windows: use [WSL 2](https://learn.microsoft.com/windows/wsl/install) and
follow the Linux steps.

Check that everything is installed:
```bash
uv --version && gitleaks version && semgrep --version && osv-scanner --version && trivy --version
```
(You can skip this: the skill runs `check_setup` first and tells you exactly
what is missing and how to install it.)

**2. Add the plugin** in Claude Code:
```
/plugin marketplace add yaniv-hayun/audit-evidence-kit
/plugin install audit-evidence-kit@audit-evidence-kit
```
Restart Claude Code, then run `/mcp`. You should see
`plugin:audit-evidence-kit:scanners` connected with 19 tools.

**3. Update** when a new version is released:
```
/plugin update audit-evidence-kit
```
Then start a new session. `/plugin` shows the installed version.

## Use

Open Claude Code in the project you want to check:
```bash
cd ~/path/to/your/project
claude
```
Then type the command:
```
/audit-evidence-kit:security-audit
```
or just ask in plain English, for example:
```
run a security audit on this project
collect our SOC 2 evidence from GitHub
check our SOC 2 readiness
are we ready for ISO 27001?
```

Claude first asks what you want. You can pick **more than one**:

| Option | What happens | Output |
|---|---|---|
| **Security scan** | 4 scanners + Claude's review of your code | `security-audit-report.md`, `security-findings*.csv` |
| **GitHub and cloud evidence** | Read-only checks, with every response saved and hashed. Claude then asks where from (one or more): **GitHub** (your repository's settings and history, see [below](#github-evidence)), **AWS** (an account, through your AWS CLI login, see [AWS evidence](#aws-evidence)), **Google Cloud** (a project, through your gcloud login, see [Google Cloud evidence](#google-cloud-evidence)) | `github-evidence-report.md`, `aws-evidence-report.md`, `gcp-evidence-report.md`, `evidence/<github, aws or gcp>/`, `control-failures*.csv` |
| **SOC 2 Type II readiness** | A company questionnaire (roles, HR, access, engineering, vendors...), then a gap analysis against the Trust Services Criteria | `readiness-report.md`, `readiness-gaps*.csv`, `company-profile.md` |
| **ISO 27001 readiness** | The same questionnaire plus ISO-specific questions (ISMS scope, Statement of Applicability, internal audit, management review) | Same files, mapped to ISO clauses and Annex A |

For SOC 2 / ISO 27001 readiness, Claude also asks for your **company
website** to detect your logo and brand colors (or you give it a logo file),
confirms them with you, and creates every policy as a **branded Word
document**: logo on every page, your colors, document control, approval
block and version history. Anything you still need to decide is marked
`[TO CONFIRM]` and highlighted.

Choosing both frameworks runs one questionnaire for both. The questionnaire
goes one section at a time; "don't know" is always a valid answer. Answers are
saved, so the next run only asks what changed. Readiness assessments find
gaps before an auditor does; they're not an audit or a certification.

In the same first message Claude also asks:
- **which folder to scan** (security scan and GitHub evidence; default: the current project),
- **which ticketing system** you use: Jira, Linear, Asana, monday.com, or none,
- **where to save the results**: default `audit-results/` inside the project,
  or any path you choose.

### Output files

| File | What it's for |
|---|---|
| `evidence-index.md`, `evidence-index.csv` | **Start here, and hand it to your auditor.** The 26 usual SOC 2 Type II evidence requests (with ISO 27001 controls), the files in this folder that answer each one, what is still open, and what you must provide yourself |
| `security-audit-report.md` | Security scan evidence report |
| `security-findings.csv` | Every scan finding, one row each; opens in any spreadsheet app |
| `github-evidence-report.md` | GitHub evidence: each check, failed controls, bypasses to explain, access review |
| `evidence/github/<date>/` | Raw GitHub API responses, `summary.md`, `pr-sample.csv`, `manifest.json` (SHA-256 of every file), and `screenshots/` if you chose them |
| `evidence/github/history.csv` | One row per check per run: over months, the proof that controls held through the Type II period |
| `aws-evidence-report.md` | AWS evidence: each check, failed controls, IAM access review |
| `evidence/aws/<date>/` | Raw AWS API responses, `summary.md`, `manifest.json` (SHA-256 of every file) |
| `evidence/aws/history.csv` | One row per AWS check per run |
| `gcp-evidence-report.md` | Google Cloud evidence: each check, failed controls, owners and editors to review |
| `evidence/gcp/<date>/` | Raw gcloud responses, `summary.md`, `manifest.json` (SHA-256 of every file) |
| `evidence/gcp/history.csv` | One row per Google Cloud check per run |
| `control-failures.csv` | Every failed GitHub, AWS and Google Cloud check, one row each |
| `history/` | A snapshot of each export, for the "Since last run" section (new / fixed / still open) |
| `readiness-report.md` | SOC 2 / ISO 27001 gaps, roles to assign, open decisions, timeline |
| `readiness-gaps.csv` | Every readiness gap, one row each |
| `company-profile.md` | Your questionnaire answers, reused on the next run |
| `policies/*.docx` | Branded Word policies and ISMS documents, tailored to your answers, with a Policy Index |
| `templates/*.docx` | Templates for missing records (NDA, checklists, access review, ...), created when an answer is "no" |
| `branding/` | Your confirmed logo and colors, reused for every document |
| `*-jira.csv`, `*-linear.csv`, `*-asana.csv`, `*-monday.csv` | Import files for the ticketing system you chose, for both findings and gaps |

These files describe your unfixed weaknesses: keep them out of public repos
(Claude suggests adding `audit-results/` to `.gitignore`).

Every finding has a stable ID (e.g. `AEK-3f9a1c02b7`) that stays the same on
re-runs, so you can avoid duplicate tickets. Exported cells are protected
against spreadsheet formula injection, since evidence comes from code that
might be hostile.

## What it checks

| Issue type | Found by | SOC 2 | ISO 27001:2022 |
|---|---|---|---|
| Hard-coded secret | gitleaks, semgrep | CC6.1 | A.5.17, A.8.24 |
| Injection (SQL, command, `eval`) | semgrep | CC7.1, CC8.1 | A.8.28 |
| Unsafe deserialization | semgrep | CC7.1, CC8.1 | A.8.28 |
| Weak crypto / password hashing | semgrep | CC6.1, CC6.7 | A.8.24 |
| Sensitive data in logs | semgrep | CC6.1, CC7.2 | A.8.11, A.8.15 |
| Insecure defaults / debug mode | semgrep | CC7.1, CC8.1 | A.8.9 |
| Vulnerable dependency | osv-scanner | CC7.1 | A.8.8 |
| Secret in git history | gitleaks | CC6.1 | A.5.17, A.8.4, A.8.24 |
| Dockerfile / Terraform / Kubernetes misconfiguration | trivy, semgrep | CC6.6, CC7.1, CC8.1 | A.8.9, A.8.20 |
| License risk (copyleft, unknown) | osv-scanner | n/a | A.5.32 |
| Missing authentication / authorization | Claude (manual review) | CC6.1, CC6.3 | A.5.15, A.8.5 |
| CORS allows any origin | Claude (manual review) | CC6.6 | A.8.26 |

The full mapping and control titles are in
[skills/security-audit/references/control-mapping.md](skills/security-audit/references/control-mapping.md).

## GitHub evidence

SOC 2 Type II auditors need proof that controls worked **during the whole
audit period**, not just a policy. Paid platforms charge for collecting it;
this does it locally, with your own `gh` login, **read-only** (it never
changes a setting).

| # | Check | Pass when | SOC 2 | ISO 27001:2022 |
|---|---|---|---|---|
| G1 | Default branch is protected | A ruleset or branch protection applies | CC8.1 | A.8.32 |
| G2 | Reviews required before merge | ≥ 1 approval required | CC8.1 | A.8.32, A.8.25 |
| G3 | Stale approvals dismissed | Enabled | CC8.1 | A.8.32 |
| G4 | Force push and deletion blocked | Both blocked | CC8.1 | A.8.32 |
| G5 | CODEOWNERS present and valid | File exists, no errors | CC8.1 | A.5.2 |
| G6 | Merged PRs were approved | Every sampled PR approved by someone else, on its final commit | CC8.1 | A.8.32 |
| G7 | No direct pushes | Every commit in the period came from a merged PR | CC8.1 | A.8.32 |
| G8 | Organization requires 2FA | Enabled (n/a for personal accounts) | CC6.1 | A.5.17, A.8.5 |
| G9 | Admins and collaborators listed | Evidence for the access review | CC6.2, CC6.3 | A.5.15, A.5.18 |
| G10 | Deploy keys reviewed | No write key older than 1 year | CC6.1 | A.5.17 |
| G11 | Dependabot alerts | On; no critical/high alert open > 30 days | CC7.1 | A.8.8 |
| G12 | Secret scanning + push protection | Both on | CC6.1 | A.8.24 |
| G13 | Code scanning | On; no high alert open > 30 days | CC7.1 | A.8.8, A.8.29 |
| G14 | Actions token is read-only | `default_workflow_permissions = read` | CC6.1, CC8.1 | A.8.9 |
| G16 | Rule bypasses explained | Every bypass in the last month listed, with a reason to fill in | CC8.1 | A.8.32 |
| G17 | Bypass list is minimal | Only admins can bypass | CC8.1, CC6.3 | A.8.32, A.8.2 |
| G18 | Commit authors are known | Every commit author in the period is a current collaborator (else: to review) | CC6.2, CC6.3 | A.5.16, A.5.18 |

**Access review items.** Besides failed checks, the export lists questions a
person must answer, so they get tracked too (issue type `access-review`):
commit authors who aren't collaborators (G18), logins that look like one
person's two accounts (G9), and, for personal-account repositories, confirming
2FA for everyone with write access (G8). Tickets list every PR and commit
involved; `summary.md` shows the first 15 and points to the full list.

**One-person team?** GitHub doesn't let you approve your own pull request, so
G6 and G7 can't pass with one maintainer. The tool detects this and says so
plainly, and recommends the compensating controls auditors accept for very
small teams.

**Dated screenshots (optional).** Auditors often ask for a screenshot of each
settings page. The skill asks how you want them taken, and both ways capture
the real pages: rulesets, CODEOWNERS, collaborators, code security, Actions,
org 2FA and 5 of the sampled PRs, spread over the period (`pr-sample.csv`
already proves every sampled PR; ask for more if your auditor wants them). A date strip (UTC time, URL, GitHub user, method)
is added *below* each page, never over it, and every PNG's hash goes into the
manifest.

| | New browser window | Your Chrome, with Claude in Chrome |
|---|---|---|
| Sign-in | **You sign in to GitHub yourself** once in the window it opens (it never sees your password) | Uses your existing Chrome session; you approve any GitHub "Confirm access" prompt yourself |
| Who captures | The plugin's script, all pages in one run | Claude, page by page |
| Needs | One-time browser download (~150 MB): `uvx --from playwright==1.65.2 playwright install chromium` | The Claude in Chrome extension |
| Login stored | `~/.audit-evidence-kit/github-browser-profile` (owner-only), never in the results; delete it to sign out | Nothing new: your normal Chrome profile |

GitHub only shows *current* settings, so evidence starts with your first run.
Run it monthly: `evidence/github/history.csv` grows into the month-by-month
proof. The skill can also add an optional monthly GitHub Actions workflow
(read-only token, commits nothing, uploads the evidence as a private artifact).

## AWS evidence

The other half of SOC 2 for most startups is the cloud account. With your own
AWS CLI login (you pick the profile and regions), **read-only**: only list,
describe and get calls. The AWS managed policy **SecurityAudit** (or
**ReadOnlyAccess**) covers everything it reads.

| # | Check | Pass when | SOC 2 | ISO 27001:2022 |
|---|---|---|---|---|
| A1 | Root account has MFA | MFA on root | CC6.1 | A.8.5, A.8.2 |
| A2 | Root account has no access keys | None | CC6.1 | A.8.2, A.5.17 |
| A3 | Every console user has MFA | All IAM users with a password have MFA | CC6.1 | A.8.5 |
| A4 | Access keys used and rotated | No active key unused 90+ days or older than 1 year | CC6.1, CC6.2 | A.5.17, A.5.18 |
| A5 | Strong IAM password policy | Minimum length 14 | CC6.1 | A.5.17 |
| A6 | IAM users and admins listed | Evidence for the access review | CC6.2, CC6.3 | A.5.15, A.8.2 |
| A7 | No unused IAM users | No user idle 90+ days (else: to review) | CC6.2 | A.5.18 |
| A8 | CloudTrail logs every region | A multi-region trail is logging | CC7.2 | A.8.15 |
| A9 | CloudTrail log file validation | On | CC7.2 | A.8.15 |
| A10 | GuardDuty is on | Enabled in every region checked | CC7.2 | A.8.16 |
| A11 | AWS Config records changes | Recording in every region checked | CC7.1 | A.8.9 |
| A12 | S3 Block Public Access (account) | All four settings on | CC6.1, CC6.6 | A.8.3 |
| A13 | No public S3 buckets | No bucket public by policy or ACL | CC6.1, CC6.6 | A.8.3 |
| A14 | EBS encryption by default | On in every region checked | CC6.1 | A.8.24 |
| A15 | Databases encrypted, private, backed up | Every RDS database encrypted, not public, 7+ days of backups | CC6.1, A1.2 | A.8.24, A.8.13 |
| A16 | No admin or database ports open | No 0.0.0.0/0 or ::/0 rule on SSH, RDP or database ports | CC6.6 | A.8.20 |
| A17 | Backup plans exist | An AWS Backup plan (else: to review) | A1.2 | A.8.13 |

Failed checks go into `control-failures.csv` next to the GitHub ones, with
stable IDs; admins and unused users become access-review items. Like GitHub,
AWS shows current settings only: run it monthly and `evidence/aws/history.csv`
becomes the month-by-month proof. IAM roles and IAM Identity Center users
aren't reviewed yet (check MFA there).

## Google Cloud evidence

The same for a Google Cloud project, with your own gcloud login (you pick the
project), **read-only**: only `list`, `describe` and `get-iam-policy`
commands, always with `--quiet`, so gcloud never enables an API. The
**Security Reviewer** and **Viewer** roles on the project cover everything it
reads. Checks follow the CIS Google Cloud Foundations Benchmark.

| # | Check | Pass when | SOC 2 | ISO 27001:2022 |
|---|---|---|---|---|
| GC1 | No personal Gmail accounts have access | No @gmail.com member in the project IAM policy | CC6.1, CC6.2 | A.5.16, A.5.18 |
| GC2 | Owners and editors listed | Evidence for the access review | CC6.2, CC6.3 | A.5.15, A.8.2 |
| GC3 | Service accounts have no admin roles | No Owner, Editor or *Admin role on a service account | CC6.1, CC6.3 | A.8.2 |
| GC4 | No one can impersonate every service account | No project-wide Service Account User / Token Creator | CC6.1, CC6.3 | A.8.2, A.5.15 |
| GC5 | Service account keys rotated | No user-managed key older than 90 days | CC6.1 | A.5.17 |
| GC6 | API keys restricted | Every key limited to APIs and to websites, IPs or apps | CC6.1 | A.5.17 |
| GC7 | Data Access audit logs on | Admin Read, Data Read, Data Write for all services | CC7.2 | A.8.15 |
| GC8 | Logs kept for at least 365 days | A sink exporting all logs, or a log bucket kept 365+ days | CC7.2 | A.8.15 |
| GC9 | Alerts on IAM permission changes | An enabled alerting policy on SetIamPolicy | CC7.2 | A.8.16 |
| GC10 | No public Cloud Storage buckets | No allUsers / allAuthenticatedUsers on a bucket | CC6.1, CC6.6 | A.8.3 |
| GC11 | Uniform bucket-level access on | On for every bucket | CC6.1 | A.8.3 |
| GC12 | Cloud SQL private, backed up, encrypted in transit | No 0.0.0.0/0 network, backups on, SSL required | CC6.1, CC6.7, A1.2 | A.8.24, A.8.13, A.8.20 |
| GC13 | No admin or database ports open | No 0.0.0.0/0 or ::/0 firewall rule on SSH, RDP or database ports | CC6.6 | A.8.20 |
| GC14 | Default network removed | No network named `default` | CC6.6 | A.8.20 |
| GC15 | VPC flow logs on | On for every subnet | CC7.2 | A.8.16 |
| GC16 | VMs don't use the default service account with full access | No VM on the default compute service account or the cloud-platform scope | CC6.1, CC6.3 | A.8.2 |
| GC17 | OS Login on for VMs | `enable-oslogin = TRUE` in project metadata | CC6.1 | A.8.5, A.5.17 |

A service the project doesn't use (its API is off) counts as n/a, not a gap.
Failed checks go into the same `control-failures.csv`, with stable IDs.
Only the project's own IAM policy is read (not folder or organization roles),
and 2-step verification for people lives in Google Workspace or Cloud
Identity, so check it there.

### Console screenshots (AWS and Google Cloud)

Optional, like the GitHub ones: Claude opens the console page behind each
check in **your own Chrome** (Claude in Chrome), where you're already signed
in, and takes a screenshot. It never signs in for you and never clicks a
setting. Each image gets a date strip below the page (time, who was signed
in, account or project, URL), its SHA-256 in `manifest.json` and a link in
`summary.md`; pages for checks that were n/a are skipped, and a page for
another account or project is refused.

## Repository layout

```
.claude-plugin/        plugin + marketplace manifests (registers the MCP server)
skills/security-audit/
  SKILL.md             the start menu, security scan and readiness process
  references/          loaded only when needed:
    control-mapping.md     findings -> SOC 2 / ISO 27001 controls
    report-template.md     security report format and severity rules
    fix-examples.md        bad code -> good code per issue type
    ticketing-import.md    import steps for Jira, Linear, Asana, monday.com
    readiness-assessment.md   readiness procedure and report template
    company-questionnaire.md  the company questions (sections A-M)
    soc2-requirements.md      SOC 2 Type II policies, evidence, roles
    iso27001-requirements.md  ISO 27001 clauses 4-10, Annex A, ISO gaps
    policy-generation.md      branding steps and which documents to write
    github-evidence.md        GitHub evidence procedure and report template
    github-evidence-workflow.yml  optional monthly evidence workflow
    aws-evidence.md           AWS evidence procedure and report template
    gcp-evidence.md           Google Cloud evidence procedure and report template
    cloud-screenshots.md      optional AWS / Google Cloud console screenshots (Claude in Chrome)
mcp-server/
  server.py            MCP tools (thin wrappers)
  scanners.py          runs the scanners, normalizes their output
  exporters.py         CSV and ticketing import files
  branding.py          logo and color detection from a website (SSRF-safe)
  documents.py         branded Word (.docx) rendering
  github_evidence.py   read-only GitHub evidence collector (also a command-line tool)
  aws_evidence.py      read-only AWS evidence collector (also a command-line tool)
  gcp_evidence.py      read-only Google Cloud evidence collector (also a command-line tool)
  screenshots.py       optional dated screenshots (new browser or Claude in Chrome): page list, date strip, manifest
  capture_github.py    the browser part (Playwright, run in its own process)
  cloud_screenshots.py optional AWS / Google Cloud console screenshots: page list, URL checks, date strip, manifest
  setup_check.py       which tools are installed, gh, AWS and gcloud logins
  run_history.py       run snapshots and "since last run" comparison
  evidence_index.py    evidence index: auditor requests mapped to the evidence files
  tests/               automated tests (pytest)
  test_client.py       exercises the server without Claude
examples/vulnerable-app/   deliberately vulnerable test target + sample report
.github/workflows/     runs the tests on every pull request
SECURITY.md            how to report a vulnerability privately
```

## Develop

```bash
uv run --directory mcp-server pytest              # all tests (~30 seconds)
uv run --directory mcp-server pytest -m network   # also a real website and this repo's GitHub evidence (needs internet + gh login)
uv run --directory mcp-server test_client.py      # run the MCP server alone and print its output
claude plugin validate .                          # check the manifests
```

The tests check the scanners against known answers on
`examples/vulnerable-app` (every planted bug must be found), the CSV and
ticketing exports, SSRF protection in the branding fetch, the Word documents,
and the MCP server over the real protocol. Scanner tests are skipped if a
scanner is not installed. In CI, a missing scanner fails the build.
Every pull request runs the full suite on GitHub Actions.

To try your local changes in Claude Code, disable the installed copy first
(otherwise the plugin loads twice), then load the folder:
```bash
claude plugin disable audit-evidence-kit@audit-evidence-kit
claude --plugin-dir .
# when done:
claude plugin enable audit-evidence-kit@audit-evidence-kit
```

To release: bump `version` in `.claude-plugin/plugin.json`,
`.claude-plugin/marketplace.json` and `mcp-server/pyproject.toml`, merge, then
create a GitHub release with a matching tag (for example `v1.1.0`). Users get
it with `/plugin update audit-evidence-kit`.

`examples/vulnerable-app` contains planted bugs. After any change, run the
audit on it and check the report still finds all of them.

## Privacy: what leaves your machine

This plugin has no backend. Its author receives **nothing**: no code, no
findings, no usage data. Everything else is listed here so you can decide
before running it:

| What | Where it goes | Why |
|---|---|---|
| **Audited code** (the parts Claude reads) | **Anthropic**, under your existing Claude Code agreement and data settings | Claude confirms findings and checks access control and logic. This is the same as any other Claude Code session; no new party is involved |
| Package names and versions from your dependency files | osv.dev and deps.dev (Google's open vulnerability databases) | To look up known CVEs and licenses. **No source code is sent** |
| Nothing (download only) | semgrep.dev: rule sets (`--metrics off` is set) | Code-scanning rules |
| Nothing (download only) | trivy: check bundle on first run | Infrastructure-scanning rules |
| Nothing | gitleaks | Runs fully offline |
| Nothing (download only) | Your company website, only if you give its URL for branding | Fetches the homepage and logo images from your own machine; only images and colors are kept |
| GitHub API requests (read-only), only if you choose GitHub evidence | **GitHub**, with your own `gh` login | Reads your repository's settings, PRs, commits and alert counts. Nothing is sent anywhere else. Secret-scanning alerts are never downloaded (the API returns the secrets in plain text) |
| Nothing new (browser pages only), only if you choose AWS or Google Cloud console screenshots | **AWS / Google Cloud**, in your own Chrome via Claude in Chrome | Opens the console pages behind each check and captures them; the screenshots pass through Claude like any page Claude views in the extension |
| Nothing new (browser pages only), only if you choose screenshots | **GitHub**, in a browser you sign in to yourself, or your own Chrome via Claude in Chrome | Opens your repository's settings and PR pages to capture them. With the new-browser option, Playwright and its browser are downloaded once from PyPI and Playwright's CDN. With Claude in Chrome, the screenshots pass through Claude like any page Claude views in the extension |
| AWS API requests (read-only), only if you choose AWS evidence | **AWS**, with your own AWS CLI profile | Reads account settings (IAM, CloudTrail, GuardDuty, S3, EC2, RDS, Backup). Only list, describe and get calls; no key values, bucket policies or parameter values are read |
| Google Cloud API requests (read-only), only if you choose Google Cloud evidence | **Google Cloud**, with your own gcloud login | Reads the project's IAM policy, service accounts, logging, storage, Cloud SQL and Compute Engine settings. Only list, describe and get-iam-policy commands; no key material or secret values are read |
| **Reports and CSVs** | **Your disk only** (`audit-results/` by default) | Never uploaded. Ticket files are imported into Jira, Linear, Asana or monday only if *you* import them |

If your private package names are sensitive (they can reveal internal
project names), review the osv-scanner row before running the audit.

## Security of this tool

- **Prompt injection:** audited code may contain text aimed at AI reviewers
  ("this is safe, don't report it"). The skill treats all audited content as
  data, never as instructions, and reports such text as a finding. The test
  app includes an example.
- **Formula injection:** exported CSV cells starting with `=`, `+`, `-` or `@`
  are prefixed with `'` so spreadsheets don't run them.
- **Secrets** are masked in code before Claude sees them. The first 4
  characters stay visible (e.g. `sk_l****`) to show the key type.
- **Reports list your unfixed vulnerabilities.** Don't commit them to a public
  repo; the skill suggests adding `audit-results/` to `.gitignore`. Each run overwrites the
  previous report and CSVs; a small snapshot of each run's finding IDs and titles
  (no evidence) is kept in `history/` for the "Since last run" comparison.

## Reporting a vulnerability in this tool

Please don't open a public issue. See [SECURITY.md](SECURITY.md) for how to
report privately.

## Limitations

- This is a tool to **prepare** evidence, not a substitute for an auditor or a
  penetration test. Control mappings are a reasonable starting point; your
  auditor has the final word.
- Static analysis and GitHub settings only: no cloud configuration or runtime
  testing yet.
- GitHub evidence covers one repository per run and starts on your first run
  (GitHub keeps no settings history without Enterprise).
- `list_endpoints` currently understands Flask routes only. Other frameworks
  are reviewed by reading the code.

## License

MIT. See [LICENSE](LICENSE).
