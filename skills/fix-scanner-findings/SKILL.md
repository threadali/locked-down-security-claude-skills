---
name: fix-scanner-findings
description: Turns a security scanner report into a short list of real problems and fixes them in order. Sorts true findings from false alarms, groups duplicates, ranks by real risk on this site and gives the fix for each. Use when someone pastes or uploads results from OWASP ZAP, Burp, Nessus, Qualys, Nikto, Mozilla Observatory, securityheaders.com, Wordfence, WPScan, Snyk, Dependabot, npm audit or a penetration test report and asks what to fix, what matters or how to clear the findings.
metadata:
  version: 1.0.0
---

# Fix scanner findings

A scanner lists everything it can match. A hundred lines, six real problems. This skill finds the six, fixes them in the right order and writes down why the rest can wait or do not apply.

**Source.** How the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) handles the scan reports clients forward to us with the words "is this bad".

## Before you start (restate in four lines)
1. Which tool made the report, when, and against which address or code.
2. What the site or app does and what data it holds.
3. Who needs the result. The developer, the client, an auditor.
4. Any deadline or rule behind it, such as a payment card or insurance check.

## Step 1. Read it into one table
One row per finding with the tool's id, title, level, address or file, and count. Merge duplicates. The same missing header on 400 pages is one finding with a count of 400.

## Step 2. Confirm each one
A scanner guesses from a version number or one response. Check before you fix.

| Kind of finding | How to confirm | Often a false alarm when |
|---|---|---|
| Missing or weak header | Read the live response headers | The header is set at the CDN and the scan hit the origin, or the reverse |
| Old software version | Check the real version on the server | The system vendor patched the hole without changing the version number |
| Vulnerable package | Check the package is installed in production and the broken function is used | It is a development only package or the code path is never called |
| SQL injection or XSS reported by a scanner | Read the code at that parameter and follow the input | The tool saw its text reflected inside a safely escaped place |
| Open port or service | Check from outside the network, not from inside | The scan ran from an allowed address |
| Weak TLS or cipher | Test the host directly | The scan hit a load balancer that has since been changed |
| Cookie without a flag | Find which cookie. Session cookies matter, a language preference does not | The cookie holds nothing private |
| Information disclosure | Open the address and look | It is a public file meant to be read |

Mark each as Confirmed, False alarm with the reason, or Could not confirm.

## Step 3. Rank for this site
Ignore the tool's colours and score. Ask three things of each confirmed finding. Can it be reached from the internet without a login? What does an attacker get? Is there a known working attack for it? A medium finding on the login of a shop outranks a critical one on a package that only runs in tests.

| Order | Fix first |
|---|---|
| 1 | Anything that exposes secrets, data or admin with no login. Public files, default passwords, injection |
| 2 | Holes with a public exploit in software that faces the internet |
| 3 | Broken access control and session problems |
| 4 | Missing HTTPS pieces, cookie flags, CORS mistakes |
| 5 | Headers, version banners, old TLS versions |
| 6 | Everything marked informational |

## Step 4. Fix by cause, not by line
Group findings that one change clears. One header block clears six header findings. One upgrade clears every advisory for that package. Send each group to the skill that owns it.

| Group | Skill |
|---|---|
| Headers and policy | `security-headers`, `content-security-policy` |
| Certificates, TLS, redirects, HSTS | `https-and-tls` |
| Cookies and sessions | `cookie-session-security` |
| CORS | `cors-configuration` |
| Vulnerable packages | `dependency-audit` |
| Injection and XSS in code | `injection-prevention`, `xss-prevention` |
| Server banners, listings, default files | `server-hardening` |
| WordPress core, plugins, users | `wordpress-hardening` |
| Leaked keys | `secrets-scan` |

## Step 5. Close out the rest in writing
A false alarm or an accepted risk needs one line each. What it is, why it does not apply or why it is accepted, who accepted it and until when. Auditors accept a reasoned exception. They do not accept silence.

## Step 6. Scan again
Run the same tool with the same settings. Keep both reports. Compare by finding, not by total score.

## Rules that matter
- Never fix by hiding. Blocking the scanner's address or stripping a version banner while the old software stays is not a fix.
- Never mark a finding as a false alarm without the check that shows it.
- One change at a time on a live site, with the page loaded in a browser after each.
- Removing a plugin, a package or a service to clear a finding needs the owner's yes.

## Check your work
Every row of the first table ends in one of four states. Fixed with the evidence, false alarm with the check, accepted with a name and a date, or open with an owner.

## Output format
1. Summary line. So many findings in the report, so many real, so many urgent.
2. Fix list in order. Finding, why it matters here, the fix, effort.
3. False alarms and accepted risks, one line each with the reason.
4. Could not confirm, and what access would settle it.
5. The rescan result, when one was run.

## Related skills
`website-security-audit` when there is no report yet. `security-report` to explain the result to a client. `security-incident-response` if a finding shows the site was already broken into.

## Limits
This skill works from the report and from what can be read. It cannot confirm findings behind a login or inside a network it has no access to. Those stay marked as could not confirm.
