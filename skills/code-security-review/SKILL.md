---
name: code-security-review
description: Security review of source code or a pull request that finds exploitable holes and proves each one with the path from input to damage. Covers the OWASP Top 10, with a script that lists the risky lines to read first. Use when asked for a security code review, to review a diff or pull request for vulnerabilities, to check code for SQL injection, XSS, broken access control or unsafe functions, or for a secure code audit before release.
metadata:
  version: 1.0.0
---

# Code security review

A review that reports holes a person can use, with proof, and leaves style alone. The method is to follow data. Where it comes in, what touches it, where it can do damage.

**Source.** How the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) reviews code before a client release. Entry points first, access control on every one, then the places where input becomes code.

## Before you start (restate in four lines)
1. What is reviewed. The whole repository, one feature or a diff.
2. The stack and how users log in.
3. What matters most if it leaks or breaks. Payments, personal data, admin access.
4. Whether to report only or also fix.

## Step 1. Get the leads
```
python scripts/code_scan.py .
python scripts/code_scan.py src --json
```
The script reads JavaScript, TypeScript, Python and PHP and lists lines with patterns that deserve a look. SQL built from text, shell calls, `eval`, unsafe loaders, HTML written from values, switched off certificate checks, weak hashes and random sources, open CORS, file paths and addresses taken from a request, uploads, open WordPress hooks. Real output on the made up project of this pack.

```
HIGH   Injection (1). Shell command. Pass a list of arguments and no shell
         app.py:21  subprocess.run("convert " + request.args["name"] + " out.png", shell=True)
HIGH   Injection (1). SQL built from text. Check that no user input reaches it and switch to bound parameters
         app.py:8  cur.execute("SELECT * FROM orders WHERE customer = '%s'" % request.args["customer"])
MEDIUM File access (1). File path from request data. Check for ../ and keep it inside one folder
         app.py:13  return send_file("/srv/invoices/" + request.args["file"])

15 lead(s), 7 high. Leads are lines to read, not proven holes. No lead for a file does not mean it is safe.
```
A lead is a line to read. It becomes a finding only when you can show input reaching it.

## Step 2. Map the entry points
List every way data gets in. Routes, API handlers, form posts, webhooks, file uploads, queue consumers, scheduled jobs that read outside data, admin screens. For each one write down who may call it and what it reads. This list is the review. The script cannot build it for you.

## Step 3. Ask five questions at every entry point
| Question | What a hole looks like |
|---|---|
| Who is allowed to call this, and where is that checked? | No check, a check only in the page and not in the handler, a check on role but not on ownership of the record |
| Whose record is this? | An id from the request is loaded without comparing its owner with the logged in user |
| Where does each input end up? | In a query, a shell command, a file path, an outgoing request, a template, a redirect |
| What does the caller get back? | Fields they should not see, such as password hashes, other users' emails, internal ids, stack traces |
| What happens when it is called a thousand times, or twice at once? | No rate limit on login, reset or coupon use. A balance checked and then spent in two steps |

## Step 4. Go through the ten areas
| OWASP 2025 | Read for |
|---|---|
| A01 Broken access control | Missing ownership checks, admin routes guarded only in the menu, ids that can be swapped. See `access-control-review` |
| A02 Security misconfiguration | Debug on, default accounts, open CORS, directory listings, missing headers |
| A03 Software supply chain failures | Old or abandoned packages, install scripts, unpinned build actions. See `dependency-audit` |
| A04 Cryptographic failures | Fast hashes for passwords, home made crypto, secrets in code, guessable tokens |
| A05 Injection | SQL, shell, template, path and HTML injection. See `injection-prevention` and `xss-prevention` |
| A06 Insecure design | No limit on attempts, reset flows that reveal accounts, trust in values the browser sends, such as a price |
| A07 Authentication failures | Session not renewed at login, tokens that never expire, weak reset. See `authentication-security` |
| A08 Software or data integrity failures | Loading untrusted serialized data, updates without a signature, webhooks without a signature check |
| A09 Logging and alerting failures | No record of logins, failures and admin actions. Secrets or personal data written to logs |
| A10 Mishandling of exceptional conditions | Errors that fail open, stack traces to the user, a caught error that skips the access check |

## Step 5. Prove it, then rate it
For each candidate write the path in one line. Input, the steps it passes, the sink. If you cannot write the path, it is a note, not a finding. Rate by what an attacker needs and what they get.

| Level | Meaning |
|---|---|
| Critical | No login needed, gives data of all users, code execution or admin |
| High | Any logged in user, gives other users' data or a higher role |
| Medium | Needs a special position or a victim's click, or leaks limited data |
| Low | Hard to use, small gain, or defence in depth |

## Step 6. Fix where it enters or where it lands
Fix at the sink with the safe API of the framework. Bound parameters, argument lists, auto escaping, a path check against one base folder, an allow list of hosts. Add a test that sends the attack input and expects a refusal. One finding, one commit.

## Rules that matter
- Read the handler, not only the diff. Most access control holes are in a line that is missing.
- Never report a pattern without the path. Ten proven findings beat a hundred maybes.
- Do not run an exploit against production. Prove it in a local copy or by reading.
- A secret found in code goes to `secrets-scan` and is rotated, whatever else happens.

## Check your work
Every finding has a file and line, the path from input to sink, a level, a fix and a test. Every entry point from step 2 has an answer to the five questions, or is listed as not reviewed.

## Output format
1. Verdict. Safe to release, release after fixes, or do not release, in one line with the reason.
2. Findings table, worst first. Level, title, file and line, the path, the fix.
3. For each Critical and High, the fixed code and the test.
4. Notes. Leads that were checked and are fine, with the reason.
5. Not reviewed. Files, entry points or areas left out.

## Related skills
`access-control-review`, `injection-prevention`, `xss-prevention`, `authentication-security` and `file-upload-security` for depth in one area. `secrets-scan` and `dependency-audit` for what lives outside the code. `threat-model` before the code exists.

## Limits
A review by reading cannot prove the absence of holes, and the script knows four languages and a fixed list of patterns. Logic flaws need someone who knows what the feature is for. For a system that guards money or health data, add a test by an outside specialist.
