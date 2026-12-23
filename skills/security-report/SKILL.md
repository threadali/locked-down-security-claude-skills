---
name: security-report
description: Security report a client or a manager can read in five minutes and act on. Turns audit results, scanner output or review findings into a verdict, a ranked list in plain words, the business risk of each item and a fix plan with effort. Use when asked to write up security findings, write a security audit report, a penetration test style report, a summary of vulnerabilities for a client or a board, or to explain security results to someone who is not technical.
metadata:
  version: 1.0.0
---

# Security report

Most security reports are written for the person who wrote them. This one is written for the person who has to decide what gets fixed and paid for.

**Source.** The report format the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) sends to clients after a security check. Verdict first, plain words, one page before any detail.

## Before you start (restate in four lines)
1. Who reads it and what they must decide.
2. Where the findings come from. Which checks, which tools, which dates.
3. What was in scope and what was not.
4. How the reader names things. Use their words for the site, the shop, the portal.

## The one page summary
1. **Verdict.** One sentence a non technical reader can repeat. "The shop has two problems that need fixing this week and nothing that shows it was broken into."
2. **The numbers.** Findings by level in one small table.
3. **Top three.** What could happen, in terms of the business. Customers' details read by a stranger, the site defaced, orders changed.
4. **What it takes.** Hours or days per item, and who does it.
5. **What was not checked.** So silence is never read as safety.

## One block per finding
| Field | Content |
|---|---|
| Title | What is wrong, in plain words. "Anyone can download the customer database backup" |
| Level | Critical, High, Medium, Low or Info, by the scale below |
| What could happen | The effect on the business or its customers, one or two sentences |
| Evidence | The address or file, the date, and what was seen. Never the secret itself |
| Fix | The exact change, and where |
| Effort | Minutes, hours or days |
| Check | How to see that it is fixed |

## The scale
| Level | Meaning | When to fix |
|---|---|---|
| Critical | Data or control can be taken now with no login | Today |
| High | One more step gives data or control | This week |
| Medium | Makes another hole easier to use or worse | This month |
| Low | Good practice with a small gain | With the next planned work |
| Info | Worth knowing, nothing to fix | No action |

Use one scale through the whole report. If a tool gave its own score, keep it in the evidence and rank with this one.

## Words to use
| Write | Not |
|---|---|
| A stranger can read the customer list | Unauthenticated information disclosure |
| The login cookie can be stolen by a script on the page | Session cookie lacks the HttpOnly attribute |
| The site trusts requests from any other website | Permissive cross origin policy |
| The contact form can be used to run code in a visitor's browser | Reflected XSS |

Keep the technical name in brackets after the plain one so a developer can search for it.

## Rules that matter
- Never paste a password, a key or personal data into the report. Mask it and say where it was found.
- Never write "secure" or "no vulnerabilities". Write what was checked and what was found.
- Every finding has evidence and a fix. A finding without a fix is a worry, not a result.
- Say plainly if something already looks like a break in. That part goes first.
- No fear selling. State the risk once and move to the fix.

## Check your work
Give the summary page to someone outside the project. They can say what is wrong, how bad it is and what happens next. Each finding can be checked by a second person from the evidence alone.

## Output format
1. One page summary as above.
2. Scope and method. What was checked, how, when, with whose permission.
3. Findings, worst first, one block each.
4. Fix plan. A table with item, owner, effort and date.
5. Not checked and recommended next steps.

## Related skills
`website-security-audit`, `code-security-review` and `fix-scanner-findings` produce the findings this report presents. `security-incident-response` when the report is about a break in.

## Limits
The report can only be as good as the findings behind it. It does not add checks and it is not a certificate of any standard.
