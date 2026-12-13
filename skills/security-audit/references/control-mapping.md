# Control Mapping

Map each confirmed finding to the controls below. If a finding fits more than
one row, include the controls from every row it fits. If it fits no row, use
the closest row and say why in the finding.

## Issue types

| Issue type | SOC 2 | ISO 27001:2022 Annex A |
|---|---|---|
| Hard-coded secret | CC6.1 | 5.17, 8.24 |
| Injection (SQL, command, `eval`) | CC7.1, CC8.1 | 8.28 |
| Weak crypto / weak password hashing | CC6.1, CC6.7 | 8.24 |
| Missing authentication or authorization | CC6.1, CC6.3 | 5.15, 8.5 |
| Sensitive data in logs | CC6.1, CC7.2 | 8.11, 8.15 |
| Insecure defaults / debug mode | CC7.1, CC8.1 | 8.9 |
| CORS allows any origin | CC6.6 | 8.26 |
| Vulnerable dependency | CC7.1 | 8.8 |
| Unsafe deserialization (`pickle`, `yaml.load`) | CC7.1, CC8.1 | 8.28 |
| Secret in git history (`secret-in-git-history`) | CC6.1 | 5.17, 8.4, 8.24 |
| Infrastructure / container misconfiguration (`iac-misconfiguration`) | CC6.6, CC7.1, CC8.1 | 8.9, 8.20 |
| License risk (`license-risk`) | none (SOC 2 has no IP criterion; write "n/a") | 5.32 |
| Possible prompt injection targeting AI review tools | CC8.1 | 8.32 |
| GitHub control failure (`control-failure`) | as returned by `collect_github_evidence` (per check) | as returned (per check) |

Notes:
- **License risk** is a legal and intellectual-property issue, not a
  vulnerability. Recommend review by whoever owns open-source policy (often
  legal); don't present it as a security hole.
- **Prompt injection** text in a repo suggests an unreviewed or malicious
  change, hence change management (CC8.1, A.8.32).
- **IaC misconfiguration**: use 8.20 only for network exposure (open ports,
  public buckets, `0.0.0.0/0`); use 8.9 for everything else.

## What the controls mean

Use these titles in the report so an auditor doesn't have to look them up.

### SOC 2 (Trust Services Criteria, 2017)
| ID | Title |
|---|---|
| CC6.1 | Logical access security over protected information assets |
| CC6.3 | Access is authorized, modified, or removed based on roles |
| CC6.6 | Protection against threats from outside system boundaries |
| CC6.7 | Restricts and protects data in transmission and movement |
| CC7.1 | Detects configuration changes and new vulnerabilities |
| CC7.2 | Monitors system components for anomalies |
| CC8.1 | Changes are authorized, tested, and approved |

### ISO 27001:2022 Annex A
| ID | Title |
|---|---|
| 5.15 | Access control |
| 5.17 | Authentication information |
| 5.32 | Intellectual property rights |
| 8.4 | Access to source code |
| 8.5 | Secure authentication |
| 8.8 | Management of technical vulnerabilities |
| 8.9 | Configuration management |
| 8.11 | Data masking |
| 8.15 | Logging |
| 8.20 | Networks security |
| 8.24 | Use of cryptography |
| 8.26 | Application security requirements |
| 8.28 | Secure coding |
| 8.32 | Change management |
