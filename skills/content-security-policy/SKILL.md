---
name: content-security-policy
description: Builds a Content-Security-Policy that stops injected scripts without breaking the site, and rolls it out safely. Lists what the page really loads, writes a strict nonce based policy or a host list where nonces are not possible, runs it in report only mode, then enforces it. Includes a script that reads a policy and lists what an attacker could still do. Use when asked to add or fix a CSP, when a scan flags unsafe-inline or unsafe-eval, when the console shows a CSP violation or a blocked script, or when asked about nonces, strict-dynamic or frame-ancestors.
metadata:
  version: 1.0.0
---

# Content Security Policy

A Content-Security-Policy tells the browser which scripts may run. Done well it turns most cross site scripting holes into nothing. Done badly it either breaks the site or protects nothing. The safe way is a list first, report only second, enforcement last.

**Source.** The rollout the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) uses on client sites that are full of marketing tags and still need a real policy.

## Before you start (restate in four lines)
1. How pages are made. Server rendered, static files, or a single page app.
2. Whether the server can add a fresh random value to each response.
3. The outside scripts, frames, fonts and form targets the site uses.
4. Whether a tag manager is in use and who controls what it loads.

## Check a policy
```
python scripts/csp_check.py "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net"
python scripts/csp_check.py --url https://example.com/
```
Real output for the first line.

```
FAIL  script-src                 'unsafe-inline' lets an injected script tag or an onclick attribute run, which is the attack the policy is for
      -> Move inline scripts to files or give each a nonce, then remove 'unsafe-inline'
WARN  script-src                 https://cdn.jsdelivr.net hosts files from anyone, so allowing the whole host allows any script on it
      -> Allow the exact path of your file, or use a nonce or a hash
WARN  object-src                 Plugins are not switched off
      -> Add object-src 'none'
WARN  base-uri                   Missing. An injected base tag can point every relative script at another site
      -> Add base-uri 'self' (or 'none')
WARN  frame-ancestors            Missing, so the policy does not stop other sites from framing the page
      -> Add frame-ancestors 'self' (or 'none')

1 fail, 4 warn, 4 info
```
The block is shortened by five lines.

## Step 1. List what the page loads
Open the main page types with the browser's network panel and write down, per type, every host. Scripts, styles, images, fonts, frames, connections made by script, and where forms post. Note every inline script and every `onclick` style attribute. This list is the policy.

## Step 2. Pick the kind of policy
| Site | Policy | Why |
|---|---|---|
| Server renders each page | Nonce with `'strict-dynamic'` | Strongest. No host list to maintain |
| Static files, no server logic | Hashes for the few inline scripts, plus `'self'` | No per response value is possible |
| Many third party tags that cannot change | Host list | Weaker, but far better than nothing |

The strict policy.
```
Content-Security-Policy:
  script-src 'nonce-{RANDOM}' 'strict-dynamic' https: 'unsafe-inline';
  object-src 'none';
  base-uri 'none';
  frame-ancestors 'self';
  form-action 'self'
```
`{RANDOM}` is at least 16 random bytes, base64, new for every response, and put on every script tag as `nonce="..."`. Browsers that know nonces ignore the `https:` and `'unsafe-inline'` parts. They are there only for very old browsers. With `'strict-dynamic'`, a script that carries the nonce may load further scripts, which is how a tag manager keeps working.

A host list policy for a static site.
```
Content-Security-Policy:
  default-src 'self';
  script-src 'self' https://www.googletagmanager.com;
  style-src 'self' 'unsafe-inline';
  img-src 'self' data: https:;
  font-src 'self';
  connect-src 'self' https://www.google-analytics.com;
  frame-src https://www.youtube-nocookie.com;
  object-src 'none';
  base-uri 'self';
  frame-ancestors 'self';
  form-action 'self'
```

## Step 3. Clean the page
Move inline scripts to files, or add the nonce to them. Replace `onclick="..."` attributes with listeners in a script file, because a nonce cannot cover an attribute. Replace `eval`, `new Function` and timers given a string. Inline styles can stay for now.

## Step 4. Report only first
Send the policy as `Content-Security-Policy-Report-Only`. Nothing is blocked. Browse every main flow, also checkout, login, embedded video, chat and consent banner, with the console open. Each violation names the directive and the blocked address. Decide for each. Add the source, change the page, or leave it blocked because it should not be there. To collect reports from real visitors add a `report-to` group and a `Reporting-Endpoints` header that points at an address you run. Expect noise from browser extensions.

## Step 5. Enforce
When a week of browsing and reports shows nothing real, rename the header to `Content-Security-Policy`. Keep a report only copy of the next, stricter version alongside if you want to keep tightening.

## What each directive is for
| Directive | Controls | Note |
|---|---|---|
| `script-src` | Scripts | The one that matters most |
| `object-src` | Old plugins | Always `'none'` |
| `base-uri` | The base tag | Always `'self'` or `'none'` |
| `frame-ancestors` | Who may frame you | Replaces `X-Frame-Options`. Not read from a meta tag |
| `form-action` | Where forms may post | Not covered by `default-src` |
| `default-src` | Fallback for fetch types with no own rule | Does not cover the three above |
| `connect-src` | Fetch, XHR, WebSocket | Analytics and APIs go here |
| `frame-src` | What you may frame | Video, maps, payment |
| `upgrade-insecure-requests` | Rewrites http links to https | Useful on old content |

## Mistakes that cost the most
| Mistake | What happens |
|---|---|
| `'unsafe-inline'` in `script-src` with no nonce or hash | The policy no longer stops injected scripts |
| Allowing a whole public CDN host | Any script hosted there may run, including an attacker's upload |
| The same nonce on every response | It is a password printed on the page. An injected tag reuses it |
| Enforcing without a report only phase | Checkout or login breaks in production |
| Policy in a meta tag only | `frame-ancestors` and reporting do not work there |
| Two policies from two layers | Both apply, and the page must pass each of them |

## Rules that matter
- The nonce is random per response and never cached with the page. A fully cached page needs hashes.
- Scripts first. Styles and images come later, if at all.
- A tag manager can load anything its editors add. With a strict policy, who may edit it is a security question.
- Never loosen the policy to silence a report you do not understand. Find what it is first.

## Check your work
Run the script on the final policy with no FAIL left. Load the main flows with the console open and see no violations. Then paste `<script>alert(1)</script>` into a local copy of a page and see the browser refuse it.

## Output format
1. The source list per page type.
2. The policy, with one line on why each outside source is there.
3. The page changes needed. Inline scripts moved, attributes replaced.
4. The rollout plan with dates. Report only, review, enforce.
5. The script output for the final policy and what is knowingly left loose.

## Related skills
`security-headers` for the other headers. `xss-prevention` for fixing the injection itself, since the policy is the second line and not the first. `cors-configuration` for a different question that is often confused with this one.

## Limits
A policy limits what an injected script can do. It does not remove the injection. The script judges the text of a policy and cannot see whether the nonce really changes per response. Check that by loading the page twice.
