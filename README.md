# Locked Down · Claude Security Skills and Agents

Claude Code security skills that find what is exposed on your website or in your code and fix it. You get 27 skills and 7 agents for website security audits, OWASP Top 10 code review, security headers, Content-Security-Policy, HTTPS, WordPress hardening and malware cleanup, secrets scanning, dependency audits, API and AI app security, and incident response. Install once and ask in plain words.

[![License MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-orange.svg)](#install-in-60-seconds)
[![Skills 27](https://img.shields.io/badge/skills-27-brightgreen.svg)](#the-27-security-skills)
[![Agents 7](https://img.shields.io/badge/agents-7-brightgreen.svg)](#the-security-agent-team)

**Who it is for.** Developers, freelancers and agencies who build and look after websites and web apps and have no security team to ask. Site owners who got a scan report with eighty warnings and want to know which three matter. Anyone whose WordPress site was just hacked.

**What you get.**

- A security audit of a live site that shows what a stranger can see today, ranked by real risk and not by the colour a scanner gave it
- A code review that follows input to the place it does damage and reports only what it can prove
- A scanner report turned into a short fix list, with the false alarms written down and explained
- Security headers and a content policy that pass the online graders without breaking a page
- A two account test that finds the access control holes no scanner can see
- A WordPress hardening pass in the order that prevents real hacks, and a cleanup routine for a site that is already infected
- Leaked keys found in code and git history, then rotated in the one order that works
- A response plan for the hour after a break in, so the evidence survives and the right people are told on time
- Seven small Python scripts with nothing to install, and a demo site on your own machine to try them on
- Checks that use ordinary requests only, on sites you own. Nothing deployed, deleted or rotated without your yes

## Install in 60 seconds

In Claude Code run

```
/plugin marketplace add threadali/locked-down-security-claude-skills
/plugin install locked-down-security@locked-down-security
```

Then just ask. "Is my site secure", "Review this pull request for security holes" or "My WordPress site redirects to a casino". Claude picks the right security skill by itself. You can also call one by name, for example `/locked-down-security:website-security-audit`.

Already use the [Rank Arrow marketplace](https://github.com/threadali/rankarrow-claude-skills)? Then one line is enough.

```
/plugin install locked-down-security@rankarrow
```

Prefer plain files? Copy the skills and agents into your Claude folder instead. This works in macOS, Linux and Git Bash on Windows.

```
git clone https://github.com/threadali/locked-down-security-claude-skills
mkdir -p ~/.claude/skills ~/.claude/agents
cp -r locked-down-security-claude-skills/skills/* ~/.claude/skills/
cp locked-down-security-claude-skills/agents/*.md ~/.claude/agents/
```

<details>
<summary>Update or remove</summary>

```
/plugin marketplace update locked-down-security
/plugin uninstall locked-down-security@locked-down-security
```

</details>

## The 27 security skills

The skills follow one loop. Find what is exposed, rank it, fix it, then guard it.

```mermaid
flowchart LR
  A[Find] --> B[Rank by real risk]
  B --> C[Fix]
  C --> D[Guard]
  D --> A
```

### Website security audit and scanner report skills

| Skill | Ask it to |
|---|---|
| `website-security-audit` | Check a live site from outside for exposed files, weak headers, cookies and CORS, with a script |
| `code-security-review` | Review code or a pull request against the OWASP Top 10, with a script that lists the lines to read first |
| `fix-scanner-findings` | Turn a ZAP, Nessus, Observatory, Wordfence or pentest report into a short ranked fix list |
| `threat-model` | List what can go wrong with a feature before it is built, and turn it into requirements |
| `launch-security-checklist` | Run the go live security checks and say which ones block the launch |
| `security-report` | Write findings up so a client or a manager can act on them |

### Security headers, CSP, HTTPS and server hardening skills

| Skill | Ask it to |
|---|---|
| `security-headers` | Set HSTS, framing, referrer and permissions headers on any server or host, with a script that grades a page |
| `content-security-policy` | Build a CSP with nonces, roll it out in report only mode, and check a policy with a script |
| `https-and-tls` | Fix certificates, redirects, old TLS versions and mixed content, with a script that checks a host |
| `cookie-session-security` | Set cookie flags, renew sessions at login and add CSRF protection |
| `cors-configuration` | Fix a CORS error the safe way, with an exact allow list |
| `server-hardening` | Lock down a Linux web server. SSH keys, firewall, permissions, blocked files |
| `rate-limiting-and-bot-protection` | Stop password guessing, form spam and scraping without locking out real users |
| `backup-and-recovery` | Set up backups an attacker cannot delete, and prove them with a restore test |

### Application security and OWASP Top 10 skills

| Skill | Ask it to |
|---|---|
| `authentication-security` | Build or review login, password storage, two factor, reset flows and tokens |
| `access-control-review` | Find IDOR and broken access control with a role matrix and a two account test |
| `injection-prevention` | Fix SQL injection, command injection, path traversal, SSRF and template injection |
| `xss-prevention` | Fix cross site scripting by escaping per context and sanitizing rich text |
| `file-upload-security` | Make uploads safe to store and serve, so nothing uploaded can run |
| `api-security` | Review a REST or GraphQL API against the OWASP API Top 10, with keys and webhooks |
| `llm-app-security` | Limit what prompt injection can do in a chatbot, an agent, a RAG system or an MCP tool |

### Secrets scanning and dependency audit skills

| Skill | Ask it to |
|---|---|
| `secrets-scan` | Find API keys and passwords in code and git history with a script, then rotate and clean up |
| `dependency-audit` | Sort npm audit, pip-audit, Composer and Dependabot alerts and upgrade without breaking the build |

### WordPress security skills

| Skill | Ask it to |
|---|---|
| `wordpress-hardening` | Harden WordPress or WooCommerce in the order that prevents real hacks, with an outside check script |
| `wordpress-malware-cleanup` | Clean a hacked WordPress site, close the way in and get off the blocklists |
| `wordpress-plugin-security-review` | Review plugin or theme code for missing capability checks, nonces, prepare and escaping |

### Incident response skills

| Skill | Ask it to |
|---|---|
| `security-incident-response` | Lead the hours after a break in or a leaked key. Contain, keep evidence, recover, notify |

## The security agent team

Seven Claude Code subagents that work like a small security practice. Talk to the lead. It checks permission and scope, hands each part to a specialist, checks what comes back and gives you one answer. More in [docs/agent-team.md](docs/agent-team.md).

| Agent | Talk to it when |
|---|---|
| `security-lead` | You want a site or an app checked and fixed and one plan back |
| `security-auditor` | You want to know what is wrong and how bad, before anyone changes anything. It has no edit tools and is told to change nothing |
| `hardening-engineer` | Headers, HTTPS, CORS, the server, rate limits or backups need setting up |
| `application-security-engineer` | The hole is in the code. Login, access control, injection, XSS, uploads, an API or an AI feature |
| `wordpress-security-specialist` | The site is WordPress and needs hardening, cleaning or a plugin review |
| `secrets-and-dependencies-checker` | A key leaked, or package alerts are piling up |
| `incident-responder` | Something was hacked, breached or leaked and you need the right order of steps |

## A worked example

This repo ships a made up site with the security mistakes we meet most often. It runs on your own machine only. Start it, then check it. The output below is real and unedited.

```
python docs/examples/demo_server.py --mode leaky
python skills/website-security-audit/scripts/site_check.py http://127.0.0.1:8791/ --authorized
```

```
Security check: http://127.0.0.1:8791/ (status 200)

SKIP  Transport      Local address, so HTTPS, the redirect and HSTS are not checked
FAIL  Headers        No Content-Security-Policy, so an injected script runs with nothing to stop it
WARN  Headers        No X-Content-Type-Options: nosniff, so a browser may guess a file type
FAIL  Headers        Nothing stops another site from framing this page (clickjacking)
WARN  Headers        No Referrer-Policy
INFO  Headers        No Permissions-Policy. Add one that switches off camera, microphone and location if the site does not use them
WARN  Disclosure     Headers name the software and version (Server: Apache/2.4.41 (Ubuntu), X-Powered-By: PHP/7.4.3)
FAIL  Cookies        Cookie session_id is missing HttpOnly, SameSite
INFO  Markup         1 of 1 script(s) from other hosts have no integrity attribute. First: https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js
FAIL  Errors         The error page shows a stack trace or a server path
FAIL  Exposed files  Git repository is public at /.git/HEAD
FAIL  Exposed files  Git config is public at /.git/config
FAIL  Exposed files  Environment file is public at /.env
FAIL  Exposed files  Database dump is public at /backup.sql
FAIL  Exposed files  phpinfo page is public at /phpinfo.php
WARN  Exposed files  Dependency lock file is public at /package-lock.json
FAIL  CORS           The server trusts any origin and allows credentials, so another site can read a logged in user's data
INFO  Disclosure     No security.txt, so a researcher who finds a hole has nowhere to report it

0 pass, 4 warn, 10 fail, 3 info, 1 skipped
Fix first:
  1. [Exposed files] Block /.git/HEAD on the server, then treat anything in it as leaked
  2. [Exposed files] Block /.git/config on the server, then treat anything in it as leaked
  3. [Exposed files] Block /.env on the server, then treat anything in it as leaked
  4. [Exposed files] Block /backup.sql on the server, then treat anything in it as leaked
  5. [Exposed files] Block /phpinfo.php on the server, then treat anything in it as leaked
```

The same site after the fixes from `server-hardening`, `cors-configuration`, `cookie-session-security`, `security-headers` and `content-security-policy`.

```
11 pass, 0 warn, 0 fail, 0 info, 1 skipped
```

The script never prints what is inside a file it finds. It only says the file is there. Every change, the WordPress version of the demo and the output of all seven scripts are in [docs/examples/leaky-site-before-and-after.md](docs/examples/leaky-site-before-and-after.md).

## How it behaves

Every skill restates your brief and asks who gave permission before it sends a single request. Checks use ordinary requests at a polite rate. No attack payloads, no password guessing, no tests against other people's accounts. A found secret is masked, never printed. Findings are ranked by what an attacker gains, each with evidence and a fix. Deploying, changing a live server, rotating a key, and removing a plugin, a user or a package all wait for your yes. No skill calls a site secure. It says what was checked, what was found and what was not checked.

## FAQ

### What are Claude Code skills?

A skill is a folder with a `SKILL.md` file that teaches Claude one job, such as hardening a WordPress site. Claude reads the short description of every installed skill and loads the full method only when your request matches it. That keeps the context small and the method the same every time.

### Can Claude Code do a security audit of my website?

Yes, for a site you own. The `website-security-audit` skill runs a script that reads your pages the way a visitor does and reports exposed files, weak headers, cookie flags, CORS mistakes and leaking error pages. Then it ranks what it found. It is an outside check with ordinary requests, not a penetration test, and it tells you what it could not see.

### Can Claude review my code for security vulnerabilities?

Yes. The `code-security-review` skill maps every entry point, asks who may call it and follows each input to where it lands. A script lists the risky lines first, in JavaScript, TypeScript, Python and PHP. A line only becomes a finding when the path from input to damage is written down.

### How do I fix the security headers a scan says are missing?

Ask for the `security-headers` skill with the address of your site. Its script shows which headers are missing and prints the exact lines for Nginx, Apache or Caddy. The skill also has blocks for Vercel, Netlify, Next.js, Express, Cloudflare and WordPress. A Content-Security-Policy is built by its own skill, in report only mode first, so nothing breaks.

### My WordPress site was hacked. What do I do first?

Put it in maintenance mode, change the hosting and database passwords, and take a full copy of the files, the database and the logs before you delete anything. Then ask for the `wordpress-malware-cleanup` skill. It cleans by replacing core, plugins and themes from clean sources, finds how they got in and closes it, so the site is not hacked again next week.

### I pushed an API key to GitHub. Is deleting it enough?

No. The key is still in the git history and bots copy public keys within minutes. Revoke the key at the provider first, then issue a new one. The `secrets-scan` skill walks through that order and scans the rest of the repository and its history for other secrets.

### Does it cover the OWASP Top 10?

Yes. The code review skill goes through all ten areas of the 2025 list, and there are separate skills for the ones that need depth. Access control, authentication, injection, XSS, dependencies and misconfiguration. There is also a skill for the OWASP API Top 10 and one for the OWASP list for language model apps.

### Can it protect my AI agent or chatbot against prompt injection?

It can limit the damage. There is no known complete defence against prompt injection, so the `llm-app-security` skill does not rely on the model behaving. It puts access control in code, keeps tools narrow, asks a person to confirm actions that cannot be undone and closes the routes data could leave by.

### Will it attack my site or change it by itself?

No. The scripts send ordinary GET requests, and the deeper checks only run when you state that you own the site. Nothing tries passwords or sends attack payloads. Fixes are proposed and made in your project files. Anything on a live server, and anything that removes or rotates something, waits for your yes.

### Is this a replacement for a penetration test?

No. It finds the common mistakes that get small and mid sized sites hacked, and it helps you fix them properly. A system that holds payment or health data should also be tested by an outside specialist.

### Does it work outside Claude Code?

The skills are plain Markdown in the open Agent Skills format, so other tools that read `SKILL.md` folders can use them. The scripts need only Python 3. The plugin commands and the agents need Claude Code.

### Is it free?

Yes. Everything here is under the MIT licence. You only need your own Claude plan.

## More Claude skills from Rank Arrow

All sets install the same way and work together. The hub that lists them all is [Rank Arrow · Claude Skills](https://github.com/threadali/rankarrow-claude-skills).

| Skill set | What it helps with |
|---|---|
| [Ship It](https://github.com/threadali/ship-it-webdev-claude-skills) | Web development from idea to live |
| [Fast Lane](https://github.com/threadali/fast-lane-performance-claude-skills) | Web performance and Core Web Vitals |
| [Pixel Perfect](https://github.com/threadali/pixel-perfect-design-claude-skills) | Design |
| [Page One](https://github.com/threadali/page-one-seo-claude-skills) | SEO audits, keyword research, topical maps and content briefs |
| [Answerable](https://github.com/threadali/answerable-aeo-claude-skills) | Getting cited by ChatGPT, Perplexity and Google AI Overviews |
| [SEO Agency Autopilot](https://github.com/threadali/seo-agency-autopilot-claude-skills) | Running an SEO agency day to day |
| [Converted](https://github.com/threadali/converted-cro-claude-skills) | Conversion rate optimisation |
| [Measured](https://github.com/threadali/measured-analytics-claude-skills) | Analytics and tracking |
| [Human Touch](https://github.com/threadali/human-touch-copywriting-claude-skills) | Copywriting that reads like a person |
| [Click Magnet](https://github.com/threadali/click-magnet-ads-claude-skills) | Paid ads |
| [Feed Worthy](https://github.com/threadali/feed-worthy-social-claude-skills) | Social media content |
| [Inbox Ready](https://github.com/threadali/inbox-ready-email-claude-skills) | Email marketing |
| [Press Worthy](https://github.com/threadali/press-worthy-pr-claude-skills) | Digital PR and earned coverage |
| [Pipeline Full](https://github.com/threadali/pipeline-full-sales-claude-skills) | Sales |
| [Scroll Stopper](https://github.com/threadali/scroll-stopper-video-claude-skills) | Short video |

## Why I built this

I run an SEO agency. A hacked site loses its rankings faster than anything else I know, and most of the hacked sites that reach us were open in a boring way. An old plugin, a backup left in the web folder, a password used twice. I wanted Claude to check for those first, in the order my team does, and to say plainly what it did not check.

## Contributing

Ideas and fixes are welcome as issues or pull requests. Please follow the [Contributor Covenant](https://www.contributor-covenant.org/). Report security problems in this repo privately through GitHub security advisories. To check the repo before a pull request run `python scripts/validate.py`.

## Credits

Made by Ali Sheikh. [Rank Arrow](https://rankarrow.com) · [LinkedIn](https://www.linkedin.com/in/thread-ali/) · [YouTube](https://www.youtube.com/@AliSheikhSEO) · [Facebook](https://www.facebook.com/AliSheikhSEO/)

**License** [MIT](LICENSE)
