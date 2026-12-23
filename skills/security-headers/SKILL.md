---
name: security-headers
description: HTTP security headers set up correctly so a site passes securityheaders.com and Mozilla Observatory without breaking a page. Gives the value for each header, the config for Nginx, Apache, Caddy, Cloudflare, Vercel, Netlify, Next.js, Express and WordPress, and a script that grades a live page and prints the lines to add. Use when asked to add or fix security headers, when a scan says a header is missing, or when asked about HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy or Permissions-Policy.
metadata:
  version: 1.0.0
---

# Security headers

Six response headers tell the browser to refuse the most common tricks. Each is one line of config. The work is knowing the right value and the one place to set it.

**Source.** The header set the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) puts on every site we launch, and the order we roll it out in so nothing breaks.

## Before you start (restate in three lines)
1. Where headers can be set. Web server, CDN, host config file, framework or plugin.
2. What the site embeds and where it is embedded. Outside scripts, frames, a page shown inside another site.
3. Whether every subdomain runs on HTTPS.

## Check what is there
```
python scripts/header_check.py https://example.com/
python scripts/header_check.py https://example.com/ --server nginx
python scripts/header_check.py --file headers.txt --https
```
One ordinary request, or none with `--file`, which reads saved output of `curl -sI`. Real output.

```
Security headers: https://example.com/

FAIL  Strict-Transport-Security    Missing. A first visit can be pushed down to plain HTTP
FAIL  Content-Security-Policy      Missing. An injected script runs with nothing to stop it
FAIL  X-Content-Type-Options       Missing. A browser may run an upload as a script
FAIL  Framing                      Missing. Another site can load this page in a frame and trick a click
WARN  Referrer-Policy              Missing. The browser default applies
WARN  Permissions-Policy           Missing. Any script on the page may ask for the camera, the microphone or the location

0 pass, 2 warn, 4 fail

Lines to add (nginx). The policy line is a strict starting point, test it in report only mode first:
  add_header Strict-Transport-Security "max-age=31536000" always;
  add_header X-Content-Type-Options "nosniff" always;
  add_header X-Frame-Options "SAMEORIGIN" always;
  add_header Referrer-Policy "strict-origin-when-cross-origin" always;
  add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
```
The block is shortened by three lines.

## The headers
| Header | Value to start with | What it stops | Can it break things |
|---|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000` | A first visit being pushed to plain HTTP | Yes, if any page or subdomain still needs HTTP. See the rollout below |
| `Content-Security-Policy` | Built per site | Injected scripts, framing, form hijack | Yes. It has its own skill |
| `X-Content-Type-Options` | `nosniff` | A file being run as a type it does not claim | Rarely. Only when a script is served with the wrong type |
| `X-Frame-Options` | `SAMEORIGIN` | Clickjacking in old browsers | Yes, if your page is meant to be embedded elsewhere |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Full addresses leaking to other sites | No |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | Scripts asking for device features | Only if the site uses one. Then allow `(self)` for it |

Good additions for apps with logins. `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin`. Test them, because they can break popups such as a payment or sign in window, and files other sites load from you.

Headers to remove. `X-XSS-Protection` set to 1, `X-Powered-By`, `Server` with a version, `Expect-CT`, `Public-Key-Pins`.

## Where to set them
Set them in one place only. Two layers adding the same header send it twice, and browsers then take the stricter or ignore both.

Nginx. The word `always` matters, or error pages go out bare. An `add_header` inside a `location` block drops every header set above it, so repeat the include there.
```nginx
add_header Strict-Transport-Security "max-age=31536000" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
server_tokens off;
```
Apache, in the site config or `.htaccess` with `mod_headers` on.
```apache
Header always set Strict-Transport-Security "max-age=31536000"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "SAMEORIGIN"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
Header always unset X-Powered-By
```
Netlify or Cloudflare Pages, a `_headers` file.
```
/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
```
Vercel, `vercel.json`.
```json
{ "headers": [ { "source": "/(.*)", "headers": [
  { "key": "X-Content-Type-Options", "value": "nosniff" },
  { "key": "X-Frame-Options", "value": "SAMEORIGIN" },
  { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
  { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
] } ] }
```
Next.js, `next.config.js`.
```js
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "SAMEORIGIN" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
];
module.exports = {
  poweredByHeader: false,
  async headers() { return [{ source: "/:path*", headers: securityHeaders }]; },
};
```
Express. `app.use(helmet())` from the `helmet` package sets a sound default set. Read what it sets before adding your own on top.

WordPress. Set them at the server when you can. On shared hosting use the `.htaccess` block above, or this in a small must use plugin.
```php
add_action( 'send_headers', function () {
    header( 'X-Content-Type-Options: nosniff' );
    header( 'X-Frame-Options: SAMEORIGIN' );
    header( 'Referrer-Policy: strict-origin-when-cross-origin' );
    header( 'Permissions-Policy: camera=(), microphone=(), geolocation=()' );
} );
```
Cloudflare. Rules, Transform Rules, Modify Response Header. HSTS has its own switch under SSL/TLS, Edge Certificates.

## Roll out HSTS in steps
1. Confirm every page and every file loads over HTTPS and HTTP redirects to it.
2. Start with `max-age=300`. Five minutes. Browse the site.
3. Raise to `max-age=86400`, then to `max-age=31536000` after a week with no trouble.
4. Add `includeSubDomains` only when every subdomain, also mail panels, staging and old tools, works on HTTPS.
5. `preload` is a separate decision. It is very slow to undo. Take it only when the domain will be HTTPS for good.

## Rules that matter
- One layer sets the headers. Check the live response, not the config file.
- Check an error page and a redirect too. Headers often go missing there.
- Add Content-Security-Policy with its own skill and in report only mode first.
- A grade is not the goal. An A with `unsafe-inline` everywhere protects less than a B with a real policy.

## Check your work
Run the script again on the home page, one inner page and a page that does not exist. All three show the same set. Then load the site in a browser with the console open and click through the main flows.

## Output format
1. The script output before.
2. Where the headers are set, and the exact block added.
3. The script output after, for three addresses.
4. Anything left out on purpose, with the reason. For example no `includeSubDomains` because a subdomain still runs on HTTP.
5. What broke in testing and how it was solved.

## Related skills
`content-security-policy` for the one header that needs a build of its own. `https-and-tls` before HSTS. `cookie-session-security` and `cors-configuration` for the neighbours of these headers. `website-security-audit` for the wider check.

## Limits
Headers tell an honest browser what to refuse. They do not fix a hole on the server. The script reads one anonymous response per run, so check logged in pages by hand.
