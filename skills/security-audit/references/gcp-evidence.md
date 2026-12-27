# Google Cloud evidence

Collects proof from a Google Cloud project that access, logging and
data-protection controls are in place: what a SOC 2 auditor asks for about
the cloud. Read-only: only `list`, `describe` and `get-iam-policy` commands,
always with `--quiet`, so gcloud never enables an API or changes a setting.

## 1. Check the gcloud login
`check_setup` (called at the start) reports `ready.gcp_evidence` and
`gcp.default_project` (gcloud's default project; never account names). If
gcloud is missing or not signed in, show the matching `next_steps` line (for
example `brew install --cask google-cloud-sdk`, or `gcloud auth login`) and
suggest the user runs it with `! <command>` in the prompt. Continue once it's
fixed.

## 2. Ask which project
Ask with AskUserQuestion: **Which Google Cloud project should I check?**
- **`<gcp.default_project>` (gcloud's default)**, if there is one;
- "Other" lets them type a project ID. Say it must be the project **ID**
  (e.g. `acme-prod-123`), not the display name, and that only read commands
  are run.

Never pick a project for them when the default looks like a test or personal
project: the user decides which project is in scope for the audit. One project
per call; for several projects, call the tool once per project.

## 3. Collect
Call `collect_gcp_evidence` with `results_dir` (absolute) and `project`.

- If it returns an error about the login (not signed in, expired), tell the
  user what it says (`gcloud auth login`), then retry once they have.
- If it can't open the project, check the ID with the user
  (`! gcloud projects list` shows the IDs they can see).
- If many checks are `not_available`, the account lacks read permissions: say
  that the **Security Reviewer** (`roles/iam.securityReviewer`) and **Viewer**
  (`roles/viewer`) roles on the project give the plugin everything it reads.
- `not_applicable` with "API isn't enabled" means the project doesn't use that
  service (for example no Compute Engine): that's fine, not a gap.

## 3b. Console screenshots (optional)
Read `references/cloud-screenshots.md` and follow it with `cloud: "gcp"`.

## 4. Export failed checks
`findings` holds the failed checks (`control-failure`) and an access-review
item (`access-review`: who has Owner or Editor).

Export **once**, after the last evidence part that runs (GitHub, AWS, Google
Cloud): pass every part's `findings` **unchanged** (keep each `id`) together
in **one** `export_findings` call with `kind: "control-failures"`, the chosen
ticketing system and `output_dir`. A second call would overwrite
`control-failures.csv`. If there are no findings, still call it with an empty
list (that saves the run for the next comparison).

Then call `compare_runs(results_dir, kind="control-failures")` and keep its
`summary` line.

## 5. Write the report
Save `gcp-evidence-report.md` in the results folder:

```
# Google Cloud Evidence Report — project <project> — <YYYY-MM-DD>

**Collected:** <collected_at> as <identity>
**Evidence folder:** <files.folder> (raw gcloud responses, SHA-256 manifest)

## Summary
<n> pass · <n> fail · <n> to review · <n> n/a
Since last run: <compare_runs summary>

| # | Check | Result | SOC 2 | ISO 27001 | Ticket ID |
|---|---|---|---|---|---|
(one row per check; ticket ID for failed checks from export_findings)

## Failed controls
For each failed check: what was found (detail), why it matters, the fix.
Put the most urgent first: anything open to the internet (GC10, GC12, GC13),
admin rights on service accounts (GC3), personal Gmail accounts (GC1).

## Access review (GC1, GC2)
The owners and editors, and any personal Gmail accounts, with their ticket
IDs. Ask the user to confirm each person still needs that access.

## Limitations
The `limits` list, plus every `notes` line. Say plainly that 2-step
verification for people is checked in Google Workspace or Cloud Identity,
not here, and that roles granted on the folder or organization weren't read.
```

The GitHub and AWS reports stay separate; the evidence index (built at the
end of the run) brings them together for the auditor.

## 6. Monthly runs
Like GitHub and AWS, Google Cloud only shows current settings:
`evidence/gcp/history.csv` proves the controls held month after month. Tell
the user to run this again monthly (or run `uv run --directory
<plugin>/mcp-server python gcp_evidence.py <results_dir> --project <id>` from
a scheduled job on a machine signed in with a read-only account).

## Mapping
Each check carries its own SOC 2 and ISO 27001:2022 controls; use them as
returned. Issue type `control-failure`.
