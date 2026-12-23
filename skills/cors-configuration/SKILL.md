---
name: cors-configuration
description: CORS configured so your own front end works and no other site can read your users' data. Explains what the error really means, sets an exact allow list, handles preflight and credentials, and removes the wildcard and origin echo mistakes. Use when the browser console shows a CORS error or blocked by CORS policy, when a scan reports a CORS misconfiguration or reflected origin, when setting up an API for a front end on another domain, or when asked about Access-Control-Allow-Origin, preflight or credentials.
metadata:
  version: 1.0.0
---

# CORS configuration

CORS is not a protection you add. Browsers already stop one site from reading another's responses. CORS is how a server opens that door for chosen sites. The security mistake is opening it for everyone to make an error go away.

**Source.** How the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) sets up APIs that are called from a front end on another host.

## Before you start (restate in three lines)
1. The origin of the page making the call and the origin of the API. Scheme, host and port each count.
2. Whether the call carries cookies or an `Authorization` header.
3. Who should be allowed. Your own front ends only, named partners, or everyone.

## Read the error first
| Console message | Meaning | Fix |
|---|---|---|
| No `Access-Control-Allow-Origin` header is present | The server did not allow this origin, or the request failed before the CORS code ran, often a 500 or a redirect | Check the real status first. Then add the origin |
| The value must not be the wildcard when credentials mode is include | `*` together with cookies | Answer with the exact origin and `Access-Control-Allow-Credentials: true` |
| Response to preflight does not pass | The `OPTIONS` request is not answered, or is behind the login | Answer `OPTIONS` with 204 before authentication runs |
| Header or method is not allowed | A custom header or a verb is missing from the allow lists | Add it to `Access-Control-Allow-Headers` or `Access-Control-Allow-Methods` |
| Works in curl, fails in the browser | Normal. Only browsers enforce this | Nothing is wrong with curl |

## The safe pattern
```js
const ALLOWED = new Set(["https://app.example.com", "https://admin.example.com"]);

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Vary", "Origin");
  }
  if (req.method === "OPTIONS") {
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Max-Age", "600");
    return res.sendStatus(204);
  }
  next();
});
```
Compare the whole origin string with a fixed list. `Vary: Origin` keeps a cache from handing one origin's answer to another.

```python
# Django with django-cors-headers
CORS_ALLOWED_ORIGINS = ["https://app.example.com"]
CORS_ALLOW_CREDENTIALS = True
```
```python
# FastAPI
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"],
                   allow_credentials=True, allow_methods=["*"], allow_headers=["Content-Type", "Authorization"])
```
```nginx
map $http_origin $cors_origin {
    default "";
    "https://app.example.com" $http_origin;
}
add_header Access-Control-Allow-Origin $cors_origin always;
add_header Vary Origin always;
```

## Mistakes and what they allow
| Mistake | What an attacker can do |
|---|---|
| Echo any `Origin` back with credentials allowed | Any website a logged in user visits can read that user's data from your API |
| Match with "ends with example.com" or a loose pattern | `evilexample.com` or `example.com.evil.net` passes |
| Allow `null` | A sandboxed frame or a local file sends `null`, so anyone can |
| Trust every subdomain | One forgotten subdomain with an XSS hole or a takeover opens the API |
| `*` on an API on an internal network | A public page in an employee's browser can read it |
| No `Vary: Origin` behind a cache | One origin's allow header is served to another |

`Access-Control-Allow-Origin: *` without credentials is right for truly public data, such as a public feed or open fonts. It is wrong for anything a login protects.

## What CORS does not do
- It does not stop the request from reaching the server. A forged post still arrives. That is CSRF, covered in `cookie-session-security`.
- It does not protect against tools outside a browser. Authentication does that.
- It is not Content-Security-Policy. That one controls what your page may load.

## Rules that matter
- Set CORS in one place. The app or the proxy, never both.
- The allow list lives in config, with production, staging and local origins kept apart.
- Local development origins never ship in the production list.
- Do not answer the preflight differently from the real request.

## Check your work
```
curl -s -o /dev/null -D - -H "Origin: https://app.example.com" https://api.example.com/me
curl -s -o /dev/null -D - -H "Origin: https://not-allowed.example" https://api.example.com/me
curl -s -o /dev/null -D - -X OPTIONS -H "Origin: https://app.example.com" -H "Access-Control-Request-Method: POST" https://api.example.com/me
```
The first shows the allow headers. The second shows none. The third answers 204 with methods and headers. The site check script in `website-security-audit` runs the second test for you.

## Output format
1. The origins involved and whether credentials are sent.
2. What the error or the finding really was.
3. The allow list and the config, in the one place it is set.
4. The three curl checks with their results.
5. Anything that stays open, with the reason.

## Related skills
`api-security` for the rest of the API. `cookie-session-security` for CSRF and `SameSite`. `content-security-policy` for the other header people mix this up with.

## Limits
This covers browsers calling HTTP APIs. WebSocket origins are checked by your own code at the handshake and are not covered by these headers.
