---
name: rate-limiting-and-bot-protection
description: Rate limiting and bot protection that stops password guessing, credential stuffing, form spam, scraping and floods without locking out real users. Picks the limit per endpoint, the key to count by, the answer to send and the layer to do it in, with config for Nginx, Cloudflare, Express and Django. Use when a login is under brute force attack, a contact form or signup gets spam, an API is being scraped or hammered, a site is hit by bad bots or a small DDoS, or when asked how to add rate limiting, a CAPTCHA or a WAF rule.
metadata:
  version: 1.0.0
---

# Rate limiting and bot protection

Anything a person does once and a script can do a million times needs a limit. Login, password reset, signup, search, checkout, any form that sends an email.

**Source.** The limits the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) sets on client sites after the first wave of fake signups or login attempts.

## Before you start (restate in four lines)
1. What is being abused, and the evidence. Log lines, counts per hour, addresses.
2. The layers available. CDN or WAF, web server, the app.
3. Who the real heavy users are. An office behind one address, a partner's server, a mobile app.
4. What must never be blocked. Search engine crawlers, payment callbacks, uptime monitors.

## Step 1. Look at the logs
Count requests per address, per path and per user agent for the bad period.
```
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head -n 20
awk '$7 ~ /login|wp-login|xmlrpc/ {print $1}' access.log | sort | uniq -c | sort -rn | head -n 20
```
One address with thousands of hits is a simple block. Thousands of addresses with a few hits each is credential stuffing or a botnet, and limits per address alone will not hold.

## Step 2. Set a limit per endpoint
| Endpoint | Count by | Starting limit | When it trips |
|---|---|---|---|
| Login | Account name, and separately the address | 5 failures per account in 15 minutes, 20 per address | Slow down, then a challenge. Never a hard lock that lets an attacker lock out the owner |
| Password reset, email verify | Account and address | 3 per hour per account | Same answer as success, send nothing |
| Signup | Address and device | 3 to 5 per hour per address | Challenge |
| One time code check | Account | 5 tries per code, then a new code is needed | Refuse |
| Contact and comment forms | Address | 5 per hour | Challenge or hold for review |
| Search and listing API | Key or session, else address | 60 per minute | 429 with `Retry-After` |
| Expensive jobs such as export or PDF | Account | A few per hour | 429 |
| Everything else | Address | A generous cap, such as 300 per minute | 429 |

Answer with status 429 and a `Retry-After` header. Count failures, not successes, on login.

## Step 3. Put it in the right layer
The edge is cheapest. The app knows who the user is. Use both. The edge for volume, the app for per account rules.

Nginx.
```nginx
limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;
limit_req_zone $binary_remote_addr zone=general:10m rate=10r/s;
limit_req_status 429;

location = /login { limit_req zone=login burst=5 nodelay; proxy_pass http://app; }
location /        { limit_req zone=general burst=40 nodelay; proxy_pass http://app; }
```
Cloudflare. A rate limiting rule on the login path, for example 10 requests per minute per address with a managed challenge. Bot Fight Mode for the plain bad bots. A WAF custom rule that challenges requests to the login from countries with no customers, if the business really has none there.

Express.
```js
const rateLimit = require("express-rate-limit");
app.use("/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true }));
```
Django. `django-ratelimit` on the view, or `django-axes` for login failures per account. Behind a proxy, read the client address from the header your proxy sets and only from that proxy. Otherwise every visitor shares one address, or an attacker sends a fake header and gets a fresh address each time.

## Step 4. Stop form spam
Cheapest first.
1. A hidden field real people leave empty, and a minimum time between page load and submit.
2. A server side check that the content makes sense. Links in a name field, the same text posted twice.
3. An invisible challenge such as Cloudflare Turnstile, checked on the server.
4. A visible CAPTCHA only if the rest fails. It costs real signups.

## Step 5. Credential stuffing
Attackers replay passwords leaked elsewhere, slowly, from many addresses. Limits per address do not see it.
- Limit per account and watch the overall failure rate of the login.
- Refuse passwords known from breaches at signup and at change.
- Offer two step login, and require it for admins.
- Tell the user about a login from a new device.
- Give the same answer and timing for "no such user" and "wrong password".

## Step 6. Crawlers and scrapers
`robots.txt` is a request, not a control. Good crawlers obey it. To confirm a real search crawler, look up the address's host name and then look that name up again. A user agent string alone proves nothing. Block by behaviour, such as rate and path pattern, not by name.

## Rules that matter
- Start in log only or challenge mode, read what would have been blocked, then enforce.
- Never block an address range on a hunch. Mobile networks and offices share addresses.
- Blocking a country, a network or a crawler is a business decision. It waits for the owner's yes.
- Keep an allow list for payment callbacks, monitoring and known partners.
- A limit that is never reviewed becomes either useless or a support problem.

## Check your work
Send requests past the limit with a small loop and see 429 with `Retry-After`. Log in normally from a second device at the same time and see it work. Check a day later that real users were not caught, by reading the blocked log.

## Output format
1. What the logs show. Who, what, how much.
2. The limit table for this site.
3. The config per layer.
4. The test results, including the real user check.
5. What to watch and when to review.

## Related skills
`authentication-security` for the login behind the limit. `server-hardening` for fail2ban and the firewall. `wordpress-hardening` for `xmlrpc.php` and the WordPress login. `api-security` for per key quotas.

## Limits
Limits and challenges stop cheap automation. A patient attacker with many addresses and real browsers needs a paid bot service and people watching. A large DDoS is handled by the network provider or the CDN, not on the server.
