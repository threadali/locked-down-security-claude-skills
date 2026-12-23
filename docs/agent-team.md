# The agent team

A team of Claude Code agents that work like a small security practice. You talk to the security lead. The lead checks permission and scope, hands each part to the right specialist, checks what comes back and gives you one result. Nothing is deployed, deleted or changed on a live server without your approval.

| Agent | Does | Skills it uses |
|---|---|---|
| `security-lead` | Scopes, plans, hands off, checks and reports back | website-security-audit, security-report, launch-security-checklist, and the rest through the team |
| `security-auditor` | Finds, proves and ranks problems. Read only | website-security-audit, fix-scanner-findings, threat-model, launch-security-checklist, security-report |
| `hardening-engineer` | Fixes configuration around the site | security-headers, content-security-policy, https-and-tls, cookie-session-security, cors-configuration, server-hardening, rate-limiting-and-bot-protection, backup-and-recovery |
| `application-security-engineer` | Finds and fixes holes in code | code-security-review, access-control-review, authentication-security, injection-prevention, xss-prevention, file-upload-security, api-security, llm-app-security, threat-model |
| `wordpress-security-specialist` | Hardens, cleans and reviews WordPress | wordpress-hardening, wordpress-malware-cleanup, wordpress-plugin-security-review |
| `secrets-and-dependencies-checker` | Finds leaked keys and vulnerable packages | secrets-scan, dependency-audit |
| `incident-responder` | Takes charge when something was broken into or leaked | security-incident-response, wordpress-malware-cleanup, backup-and-recovery |

## How a job flows
1. You ask the lead, for example "check our shop before the relaunch on Monday".
2. The lead restates the brief in five lines and confirms who gave permission to test.
3. The auditor runs the outside check and the code scan and ranks what it finds.
4. The lead hands each finding to its specialist, one area each, and they work at the same time on separate files.
5. Each specialist checks before and after and reports with evidence.
6. The lead checks the results, then stops for your yes before anything goes live.
7. You get one answer with the verdict first, then what changed, then open questions with a recommended answer for each.

## Hand off rules every agent follows
- Permission to test is on record before the first request. Checks use ordinary requests only.
- Every finding has evidence, a level and a fix. Every fix is checked again afterwards.
- Two agents never edit the same file at the same time.
- Work is committed after every working step. You approve anything that is pushed, deployed or changed on a live system.
- Removing a plugin, a user, a package, a file or a service needs your yes, with a disable or restorable option offered first.
- Secrets are masked in everything written down, and rotated when found.
- Anything not checked is marked as not checked. No agent calls a site secure.
