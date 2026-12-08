# Security Policy

RitualDev-Lab prioritizes the security and integrity of **PromptShield** and the developer ecosystem.

## Supported Versions
| Branch / Release | Supported |
| :--- | :--- |
| Latest `main` | :white_check_mark: |
| Active Releases | :white_check_mark: |

## Reporting Vulnerabilities
Please do **NOT** report security vulnerabilities via public GitHub issues.

Send security reports privately to:
**security@ritualdev.in**
or use GitHub Private Vulnerability Reporting if enabled.

### Response Timelines
- **Initial Acknowledgment**: Target within 24 hours.
- **Triage & Assessment**: Target within 48 hours.
- **Fix & Advisory**: Coordinated release target within 7-14 days.

## Threat Model & Boundaries
- **What Is Inspected**: Prompts entered in supported browser AI chat UIs (extension edition) and text/files passed to the local wrapper CLI (`bin/promptshield.js`).
- **Local vs. Egress Boundary**: Pattern matching, entropy checks, and DOM/CLI masking run locally on the host. No prompt contents leave the machine to RitualDev servers in the default local mode; enterprise SIEM/fleet forwarding exists only in explicitly configured commercial fleet deployments of [`PromptShield-Core`](https://github.com/RitualDev-Lab/PromptShield-Core).
- **Retention**: Community extension/CLI does not persist raw prompt payloads to external services; local audit records stay on the user's browser storage or local disk.
- **Out-of-Scope**: Compromised browser/host OS profiles, uninspected native desktop apps or direct API calls bypassing browser hooks, and organizational compliance certification (technical controls only).
