---
name: website-security-audit
description: Website security audit from the outside that tells a site owner what an attacker can see today and what to fix first. Checks HTTPS, security headers, cookies, exposed files such as .git and .env, CORS, error pages and security.txt with a script that sends only ordinary requests, then ranks the findings by real risk. Use when asked to audit or check the security of a live website, scan a site for exposed files and weak headers, find out if a site is secure or vulnerable, or review a site you own or just took over for security holes.
metadata:
  version: 1.0.0
---

# Website security audit

A check of a live site from the outside, the way a stranger sees it. It finds the mistakes that get small sites hacked most often. A public backup, a readable `.env`, a login cookie any script can read, a server that trusts every origin.

**Source.** The pre launch security pass the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on the sites we build and take over. Outside view first, ranked by what an attacker would use first.

## Step 0. Permission
Run this only on a site the person owns or holds written permission to test. Ask if it is not clear, and write down who gave permission, for which domain and on which date. No permission means no requests at all, not even the header check. This skill sends ordinary GET requests at a polite rate. It never sends payloads, never tries a login and never guesses passwords or addresses beyond the fixed list in the script.

## Before you start (restate in four lines)
1. The domain, and who gave permission to test it.
2. What the site does. Brochure, shop, app with logins, API.
3. The platform and host if known. WordPress, Shopify, a framework, a static host.
4. What may be changed afterwards, and by whom.

## Run the check
```
python scripts/site_check.py https://example.com/ --authorized
python scripts/site_check.py https://example.com/ --authorized --json
```
Without `--authorized` it reads one page only. With it, it also asks for 18 files that should never be public, sends one request with a made up `Origin`, and reads the 404 page and `security.txt`. Standard library only. It never prints what is inside a file it finds. Real output from the demo site that ships with this pack.

```
Security check: http://127.0.0.1:8791/ (status 200)

SKIP  Transport      Local address, so HTTPS, the redirect and HSTS are not checked
FAIL  Headers        No Content-Security-Policy, so an injected script runs with nothing to stop it
WARN  Headers        No X-Content-Type-Options: nosniff, so a browser may guess a file type
FAIL  Headers        Nothing stops another site from framing this page (clickjacking)
WARN  Disclosure     Headers name the software and version (Server: Apache/2.4.41 (Ubuntu), X-Powered-By: PHP/7.4.3)
FAIL  Cookies        Cookie session_id is missing HttpOnly, SameSite
FAIL  Errors         The error page shows a stack trace or a server path
FAIL  Exposed files  Git repository is public at /.git/HEAD
FAIL  Exposed files  Environment file is public at /.env
FAIL  Exposed files  Database dump is public at /backup.sql
FAIL  CORS           The server trusts any origin and allows credentials, so another site can read a logged in user's data

0 pass, 4 warn, 10 fail, 3 info, 1 skipped
```
The block above is shortened by seven lines. The full run, and the same site after the fixes, is in `docs/examples/leaky-site-before-and-after.md` of the pack.

## Then look by hand
The script covers what one anonymous request can show. Add these, still with ordinary requests.
1. **Every kind of page.** Run the script on the home page, a login page, a form page and one API address. Headers often differ per route.
2. **After login.** Log in with a test account and read the `Set-Cookie` lines in the browser's network panel. Session cookies are the ones that matter.
3. **Subdomains you own.** Old staging and test hosts are where forgotten files live. List them from DNS, not by guessing.
4. **Admin and login addresses.** Are they reachable by everyone, and do they limit attempts? Note it. Do not test it by trying passwords.
5. **Source maps and comments.** Open the main script in the browser. A `.map` file next to it gives away the original source.
6. **What the site runs.** Note the platform and version when the site states it. Old versions go to `dependency-audit` or `wordpress-hardening`.

## Rank the findings
Rank by what an attacker gains and how little they need to gain it. A missing header is never above a readable database dump.

| Level | Meaning | Typical finding |
|---|---|---|
| Critical | Data or control can be taken now, with no login | Public `.env`, `.git`, database dump, backup archive, admin with a default password |
| High | One more step gives data or control | CORS that trusts any origin with credentials, session cookie readable by script, stack traces with paths and queries, no HTTPS on a login |
| Medium | Makes another hole worse or easier to use | No Content-Security-Policy, no framing protection, old TLS, version numbers shown |
| Low | Good practice, small gain | No Permissions-Policy, no `security.txt`, lock file readable |
| Info | Worth knowing, nothing to fix | Third party scripts without integrity hashes |

## What to do with each finding
| Finding | First action | Skill |
|---|---|---|
| A secret file was public | Treat every key and password in it as leaked. Rotate first, block second | `secrets-scan`, `security-incident-response` |
| Missing or weak headers | Add them at the server or the CDN | `security-headers`, `content-security-policy` |
| HTTPS, redirect, HSTS, certificate | Fix transport before anything else on a login site | `https-and-tls` |
| Cookie flags | Set them where the session is created | `cookie-session-security` |
| CORS trusts everyone | Replace the echo with an allow list | `cors-configuration` |
| Error pages leak | Plain error page, detail to the log | `server-hardening` |
| WordPress | Run the WordPress check next | `wordpress-hardening` |

## Rules that matter
- A finding needs evidence. The request, the status and the line of output that shows it.
- Never open, download or quote a secret file to prove it is there. That it answers with the right signature is proof enough.
- If a file with secrets was public, say so first and plainly. It is an incident, not a line in a table.
- Passing this check does not make a site secure. Say what was not checked.

## Check your work
Run the script again after the fixes, on the same addresses. Every FAIL is gone or explained. Then ask someone to load the site in a browser with the console open, because a strict header can break a page.

## Output format
1. Verdict in two lines. The worst thing found and whether anything is urgent.
2. Scope. Domain, addresses checked, date, who gave permission.
3. Findings table, worst first, with level, evidence and fix.
4. Fix order. What to do today, this week, later.
5. Not checked. Always includes access control, injection, logins and anything behind a login, which the outside view cannot see.

## Related skills
`code-security-review` for the inside view. `fix-scanner-findings` when a scanner report already exists. `security-report` to write this up for a client. `launch-security-checklist` before a go live.

## Limits
This is an outside view with ordinary requests. It cannot find broken access control, injection, weak passwords or logic flaws, and it is not a penetration test. A clean run means the common front door mistakes are absent, nothing more.
