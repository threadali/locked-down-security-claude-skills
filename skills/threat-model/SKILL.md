---
name: threat-model
description: Threat model for a feature or a system that lists what can go wrong before the code is written, ranks it and turns it into build requirements. Draws the data flow, marks the trust boundaries and walks each one with STRIDE. Use when designing a new feature that handles logins, payments, personal data, file uploads or third party access, when asked for a threat model, a security design review or abuse cases, or when asked what could go wrong with this design.
metadata:
  version: 1.0.0
---

# Threat model

One hour before the build saves a rewrite after it. A threat model answers four questions. What are we building, what can go wrong, what will we do about it, and did we do it.

**Source.** The design check the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs before building anything that holds logins, payments or personal data.

## Before you start (restate in four lines)
1. The feature in one sentence, and who uses it.
2. The data it touches, and which of it would hurt if it leaked or changed.
3. The parts involved. Browser, server, database, queues, outside services.
4. Who might attack it and why. A stranger, a logged in customer, a staff member, a competitor.

## Step 1. Draw the flow
List the actors, the processes, the data stores and the arrows between them. A Mermaid diagram is enough. Then mark each **trust boundary**, the places where data passes from a side you do not control to a side you do. Browser to server. Server to an outside API and back. A webhook coming in. A file a user uploaded. An admin panel. Most threats live on these lines.

## Step 2. Walk each boundary with STRIDE
| Letter | Ask | Example |
|---|---|---|
| Spoofing | Can someone pretend to be another user or service? | A webhook with no signature check, a reset link that can be guessed |
| Tampering | Can data be changed on the way or at rest? | A price sent by the browser, an id in a hidden field |
| Repudiation | Could someone deny an action because nothing recorded it? | A refund with no log of who issued it |
| Information disclosure | Can someone read what they should not? | An API that returns the whole user record, an export address with no login |
| Denial of service | Can it be made slow or unusable cheaply? | An unbounded search, an upload with no size limit, a login that locks out real users |
| Elevation of privilege | Can a user get rights they were not given? | A role field accepted from the request, an admin route checked only in the menu |

Write each threat as one sentence. Who does what to which part, and what they gain.

## Step 3. Add the abuse cases
STRIDE finds technical threats. Also ask how an honest feature gets misused. Coupons applied twice by two requests at once. Invitations used to send spam. A free trial restarted with a new email. A password reset used to find out who has an account. A review form used to post links.

## Step 4. Rank
Score each threat for how likely it is and how bad it is, each as low, medium or high. Likely means little skill and no special access. Bad means many users, money, or data that cannot be taken back. Work on high and high first. Anything low and low is written down and left.

## Step 5. Decide for each
| Decision | Meaning |
|---|---|
| Prevent | Change the design so it cannot happen. The server looks up the price itself |
| Reduce | Add a control. Rate limit, signature check, ownership check, size limit |
| Detect | Log it and alert, when it cannot be stopped outright |
| Accept | Write down who accepted it and why |

Every Prevent and Reduce becomes a requirement with a test. "A user who asks for another user's invoice gets a 404, and a test proves it."

## Step 6. Check it after the build
Go back through the list with the code in hand. Each requirement has a test that passes. New parts added during the build get their own pass.

## A short worked example
Feature. Customers download their invoices as PDF from `/invoices/{id}/download`.

| Threat | Rank | Decision | Requirement |
|---|---|---|---|
| A logged in customer changes the id and reads another customer's invoice | High, high | Prevent | The handler loads the invoice by id and owner together. Test with two accounts |
| A stranger guesses the address with no login | Medium, high | Prevent | The route requires a session. Ids are random, not counting up |
| The PDF is built from customer text that holds HTML and the renderer fetches an outside address | Medium, medium | Reduce | Escape all customer text. The renderer has no network access |
| Someone requests thousands of PDFs to exhaust the server | Medium, low | Reduce | Rate limit per account. Cache the built file |
| Support staff download invoices with no trace | Low, medium | Detect | Log staff downloads with the staff id |

## Rules that matter
- Model the design that will be built, not an ideal one.
- A threat without a decision is not finished.
- Keep it short. One page that is read beats ten that are filed.
- Do it again when the design changes at a trust boundary.

## Check your work
Every trust boundary has at least one threat or a note saying why none applies. Every high threat has a decision, an owner and a test.

## Output format
1. The feature and its data in three lines.
2. The flow diagram with trust boundaries marked.
3. Threat table. Threat, rank, decision, requirement, test.
4. Accepted risks with the name of who accepted them.
5. Open questions about the design.

## Related skills
`access-control-review`, `authentication-security` and `api-security` for the controls most threats need. `code-security-review` to check the build against the model. `llm-app-security` when the feature has a language model in it.

## Limits
A threat model is only as good as the picture of the system. Parts nobody mentioned are not covered. It ranks by judgement, not by measurement.
