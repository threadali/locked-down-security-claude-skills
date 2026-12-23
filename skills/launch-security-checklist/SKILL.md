---
name: launch-security-checklist
description: Pre launch security checklist for a website or web app that catches what gets new sites hacked in their first month. Goes through transport, headers, secrets, debug settings, accounts, access control, forms and uploads, dependencies, backups, monitoring and legal basics, and returns a go or no go with the blockers named. Use when a site, app, store or API is about to go live or a redesign or migration is about to be switched over, when asked for a security checklist, a go live security review or production readiness check, or when taking over a site built by someone else.
metadata:
  version: 1.0.0
---

# Launch security checklist

The cheapest moment to fix a security problem is the day before launch. This is the list to run then. Each line has a check you can do in a minute and a clear pass.

**Source.** The go live gate the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs before any client site is switched over.

## Before you start (restate in four lines)
1. What is launching and on which domain.
2. What it does. Logins, payments, forms, uploads, an API.
3. Where it runs and who can deploy.
4. The launch date, and who can say no go.

## How to run it
Run it against the production setup, not staging. The two often differ in exactly the settings that matter. Mark each line pass, fail or not applicable, with the evidence. A blocker stops the launch. The rest gets an owner and a date.

## Blockers
| # | Check | How to check | Skill |
|---|---|---|---|
| 1 | HTTPS everywhere, HTTP redirects, certificate valid and renewing | The TLS script, plus `http://` on three deep pages | `https-and-tls` |
| 2 | No secret file is public. `.env`, `.git`, backups, dumps, phpinfo | The site check script with `--authorized` | `website-security-audit` |
| 3 | No secrets in the repository or in front end code | The secret scan with `--history`, and a search of the built scripts | `secrets-scan` |
| 4 | Debug is off. No stack traces, no debug toolbar, no verbose errors | Request a page that does not exist and one that errors | `server-hardening` |
| 5 | No default, test or shared accounts. Admins use two factor | Read the user list | `authentication-security` |
| 6 | Every route that needs a login has one, and users see only their own records | The two account test on the main objects | `access-control-review` |
| 7 | Session cookies have Secure, HttpOnly and SameSite | Log in and read the cookie | `cookie-session-security` |
| 8 | No known critical hole in production packages, platform or plugins | The audit command of the stack | `dependency-audit` |
| 9 | Admin panels, database and internal tools are not open to the internet | A port scan of your own host from outside | `server-hardening` |
| 10 | A backup exists off the server and one restore has been done | The restore test record | `backup-and-recovery` |
| 11 | Staging and old versions are closed or protected | Request them from outside | `server-hardening` |

## Should be done, with a date if not
| # | Check | Skill |
|---|---|---|
| 12 | The five basic security headers are set on pages, errors and redirects | `security-headers` |
| 13 | A Content-Security-Policy, at least in report only mode | `content-security-policy` |
| 14 | Limits on login, reset, signup and forms that send email | `rate-limiting-and-bot-protection` |
| 15 | File uploads are type checked, renamed and not executable | `file-upload-security` |
| 16 | CORS allows named origins only | `cors-configuration` |
| 17 | Forms and changing requests have CSRF protection | `cookie-session-security` |
| 18 | User content is escaped on every page that shows it | `xss-prevention` |
| 19 | Logs record logins, failures and admin actions, hold no secrets, and someone gets the alerts | `server-hardening` |
| 20 | Uptime and certificate expiry are monitored | `https-and-tls` |
| 21 | Server and platform are updated and automatic security updates are on | `server-hardening`, `wordpress-hardening` |
| 22 | A `security.txt` with a contact that is read | `website-security-audit` |
| 23 | The people who leave after launch lose access. Agency, freelancers, temporary keys | `authentication-security` |
| 24 | Someone is named to call when something goes wrong, and knows the first three steps | `security-incident-response` |

## Things that differ between staging and production
Check these on production itself, because they are the usual surprises.
- Environment variables, especially the debug flag, the allowed hosts list and the session secret.
- Test payment keys swapped for live ones, and the live ones not in the repository.
- The `robots.txt` and any password protection that was on staging.
- Seed data, test users and sample content.
- Email going to real people, with SPF, DKIM and DMARC set for the domain so it cannot be faked easily.
- The CDN or proxy in front. Headers, the real client address, cache rules for logged in pages.
- File permissions and ownership after the deploy.

## After the switch
Within the first hour, run the outside checks again on the live domain. In the first week, read the logs daily for errors, blocked requests and login failures. A new site is scanned by bots within hours of its certificate being issued.

## Rules that matter
- A blocker is a blocker. Launching with one is the owner's decision, in writing, with the risk named.
- Evidence for every pass. "Should be fine" is a fail.
- Not applicable needs a reason.
- The list is run again after any change made to pass it.

## Check your work
Every line has a mark and evidence. Each fail has an owner and a date, or is fixed. The outside checks were run on the production address, and the date and time are noted.

## Output format
1. Verdict. Go, go with named conditions, or no go, in one line.
2. Blockers that failed, each with the fix and the time it takes.
3. The full list with pass, fail or not applicable and the evidence.
4. Open items with owner and date.
5. What was not checked and the date of the first review after launch.

## Related skills
Every line points to the skill that fixes it. `threat-model` belongs earlier, at design time. `security-report` turns this list into a document for a client.

## Limits
A checklist catches known, common mistakes. It does not find flaws in the logic of the app and it is not a penetration test. For systems that hold payment or health data, add an outside test before launch.
