# AWS evidence

Collects proof from an AWS account that access, logging and data-protection
controls are in place: what a SOC 2 auditor asks for about the cloud.
Read-only: only list, describe and get calls (plus
`generate-credential-report`, which prepares IAM's user report and changes
no setting). It never changes an AWS setting.

## 1. Check the AWS login
`check_setup` (called at the start) reports `ready.aws_evidence` and
`aws.profiles` (profile names only, never keys). If the AWS CLI is missing or
no login is set up, show the matching `next_steps` line (for example
`brew install awscli`, or `aws configure sso`) and suggest the user runs it
with `! <command>` in the prompt. Continue once it's fixed.

## 2. Ask which account and regions
Ask with AskUserQuestion, both questions in one call:
- **Which AWS profile should I use?** One option per profile in
  `aws.profiles` (up to 4; "Other" lets them type one). Say that only
  read-only calls are made.
- **Which regions?** **The profile's region (Recommended)** · **Every
  enabled region** (slower: one set of calls per region). "Other" lets them
  type a list such as `us-east-1, eu-west-1`.

Never guess between profiles named like `prod` and `default`: the user picks.

## 3. Collect
Call `collect_aws_evidence` with `results_dir` (absolute), `profile`, and
`regions` (omit for the profile's region, `["all"]` for every region, or the
list they typed).

- If it returns an error about the login (expired, no credentials), tell the
  user what it says and how to sign in again, then retry once they have.
- If many checks are `not_available`, the profile lacks read permissions:
  say that the AWS managed policy **SecurityAudit** (or **ReadOnlyAccess**)
  on that user or role gives the plugin everything it reads.

## 3b. Console screenshots (optional)
Read `references/cloud-screenshots.md` and follow it with `cloud: "aws"`.

## 4. Export failed checks
`findings` holds the failed checks (`control-failure`) and access-review
items (`access-review`: who has AdministratorAccess, unused IAM users).

Pass them **unchanged** (keep each `id`) to `export_findings` with
`kind: "control-failures"`, the chosen ticketing system and `output_dir`.
If GitHub evidence also ran in this session, pass the GitHub `findings` and
the AWS `findings` together in this **one** call: a second call would
overwrite `control-failures.csv`. If Google Cloud evidence is selected too,
don't export yet: it runs next and exports everything together
(`references/gcp-evidence.md`, step 4). If there are no findings, still call it
with an empty list (that saves the run for the next comparison).

Then call `compare_runs(results_dir, kind="control-failures")` and keep its
`summary` line.

## 5. Write the report
Save `aws-evidence-report.md` in the results folder:

```
# AWS Evidence Report — account <account> — <YYYY-MM-DD>

**Collected:** <collected_at> as <identity> · **Regions:** <regions>
**Evidence folder:** <files.folder> (raw API responses, SHA-256 manifest)

## Summary
<n> pass · <n> fail · <n> to review · <n> n/a
Since last run: <compare_runs summary>

| # | Check | Result | SOC 2 | ISO 27001 | Ticket ID |
|---|---|---|---|---|---|
(one row per check; ticket ID for failed checks from export_findings)

## Failed controls
For each failed check: what was found (detail), why it matters, the fix.
Put the most urgent first: root account (A1, A2), console users without MFA
(A3), anything open to the internet (A12, A13, A16).

## Access review (A6, A7)
The IAM users with AdministratorAccess and the unused users, with their
ticket IDs. Ask the user to confirm each admin still needs admin access.

## Limitations
The `limits` list, plus every `notes` line. Say which regions were not
checked if the user chose only one.
```

If GitHub or Google Cloud evidence also ran, their reports stay separate
(`github-evidence-report.md`, `gcp-evidence-report.md`); the evidence index (built at the end of the
run) brings both together for the auditor.

## 6. Monthly runs
Like GitHub, AWS only shows current settings: `evidence/aws/history.csv`
proves the controls held month after month. Tell the user to run this again
monthly (or run `uv run --directory <plugin>/mcp-server python aws_evidence.py
<results_dir> --profile <name>` from a scheduled job on a machine with the
read-only profile).

## Mapping
Each check carries its own SOC 2 and ISO 27001:2022 controls; use them as
returned. Issue type `control-failure`.
