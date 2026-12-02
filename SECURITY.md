# Security policy

audit-evidence-kit is a security tool, so vulnerabilities in it matter. Thank
you for reporting them responsibly.

## Reporting a vulnerability

**Do not open a public issue.** Report privately instead:

1. Go to the [Security tab](https://github.com/yaniv-hayun/audit-evidence-kit/security)
   of this repository.
2. Click **Report a vulnerability** and describe the problem, how to reproduce
   it, and what an attacker could do with it.

You will get an answer within 7 days. When a fix is released, you are credited
in the release notes unless you prefer otherwise.

## Supported versions

Only the latest release gets security fixes. Update with
`/plugin update audit-evidence-kit`.

## In scope

- The MCP server (`mcp-server/`): path handling, the website fetch for
  branding (SSRF), CSV export (formula injection), Word document generation.
- Secret handling: a full secret appearing in tool output, reports or CSVs.
- The skill (`skills/`): ways for audited code to make Claude hide findings,
  run commands or write files outside the results folder (prompt injection).

## Out of scope

- Vulnerabilities in the scanners themselves (gitleaks, semgrep, osv-scanner,
  trivy): report them to those projects.
- The deliberately vulnerable code in `examples/vulnerable-app/`, including
  its fake Stripe key.
- Findings the tool misses or misclassifies: open a normal issue.
