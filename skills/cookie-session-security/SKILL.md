---
name: cookie-session-security
description: Session and cookie security so a login cannot be stolen, fixed or replayed, including whether a login token belongs in a cookie or in localStorage. Sets Secure, HttpOnly and SameSite correctly, renews the session at login, ends it properly at logout and on timeout, and protects against CSRF. Use when a scan reports a cookie without Secure, HttpOnly or SameSite, when building or reviewing login sessions, when asked about session fixation, session hijacking, CSRF tokens, the __Host- prefix, or whether to keep a token in a cookie or in localStorage.
metadata:
  version: 1.0.0
---

# Cookie and session security

After login, the session cookie is the user. Whoever holds it is logged in. This skill makes it hard to steal, useless if stolen late, and impossible to plant.

**Source.** The session rules the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) builds into every app with a login.

## Before you start (restate in three lines)
1. How sessions work now. Server side session with an id cookie, or a signed token.
2. Which cookies the site sets, and which of them carry a login.
3. Whether any page is embedded in another site or receives posts from one.

## The session cookie
```
Set-Cookie: __Host-session=<random id>; Path=/; Secure; HttpOnly; SameSite=Lax
```
| Part | Why |
|---|---|
| `Secure` | Never sent over plain HTTP |
| `HttpOnly` | Script on the page cannot read it, so an XSS hole cannot simply copy it |
| `SameSite=Lax` | Not sent on posts and background requests coming from other sites. Use `Strict` for admin panels |
| `__Host-` prefix | The browser refuses the cookie unless it is Secure, has `Path=/` and no `Domain`. A subdomain cannot overwrite it |
| No `Domain` | The cookie stays on this exact host |
| Random id | At least 128 bits from the system's secure random source. Nothing about the user in it |

`SameSite=None` is only for a cookie that must travel inside another site, such as an embedded widget. It needs `Secure`, and the endpoints need CSRF tokens.

## The session life
1. **New id at login.** Throw away the id the visitor had before logging in and issue a fresh one. This is what stops session fixation. Do the same when a role changes.
2. **Idle timeout.** End the session after a quiet period. 15 to 30 minutes for admin and money, hours for low risk.
3. **Absolute timeout.** End it after a fixed time whatever happens. A day to a few weeks.
4. **Real logout.** Delete the session on the server, then clear the cookie. Clearing the cookie alone leaves a stolen copy working.
5. **End all on password change.** Changing or resetting a password ends every other session of that user.
6. **Show and revoke.** For sensitive apps, let users see their active sessions and end them.

## Server side session or signed token
| | Server side session | Signed token such as a JWT |
|---|---|---|
| Revoke at once | Yes, delete the row | Only with a deny list or short life |
| Size | Small id | Grows with claims |
| Best for | Websites with a login | Calls between services, short lived API access |

For a normal web app use a server side session in an `HttpOnly` cookie. If tokens are used, keep the access token short lived, about 15 minutes, with a refresh token that rotates on each use and can be revoked. Do not keep login tokens in `localStorage`. Any script on the page, also a third party tag, can read it.

## CSRF
`SameSite=Lax` stops most forged posts. Add a second layer for anything that changes state.
- Use the framework's CSRF token on every form and every changing request. Django, Rails, Laravel and WordPress nonces all ship one.
- Never change state on a GET request. Lax cookies are sent on top level GET navigations.
- For JSON APIs called by your own front end, require a custom header or check `Origin` and `Sec-Fetch-Site` on the server.
- Ask for the password again before changing the email, the password or payout details.

## Framework settings
```python
# Django settings.py
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_AGE = 60 * 60 * 24 * 14
```
```js
// Express with express-session
app.set("trust proxy", 1);
app.use(session({
  name: "__Host-session",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: "lax", maxAge: 1000 * 60 * 60 * 8 },
}));
// at login
req.session.regenerate(() => { req.session.userId = user.id; res.redirect("/"); });
```
```php
// PHP
session_set_cookie_params(['path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
session_start();
// at login
session_regenerate_id(true);
```

## Rules that matter
- Fix the flags where the cookie is made. Adding them at a proxy is a patch that the next deploy can lose.
- Not every cookie needs `HttpOnly`. A theme or language cookie read by script is fine. Rank by what the cookie carries.
- The session id never appears in an address, a log line or an error message.
- The session secret comes from the environment and is rotated if it ever leaked.

## Check your work
Log in with the browser's network panel open. The id before and after login differs. The cookie shows Secure, HttpOnly and SameSite. Log out, then replay the old cookie with curl and get a redirect to login. Post a form from a local HTML file on another origin and see it refused.

## Output format
1. Cookie table. Name, purpose, flags now, flags needed.
2. Session life. What happens at login, idle, absolute limit, logout and password change, now and after.
3. CSRF cover per changing endpoint.
4. The code or settings changed.
5. The four checks above with their results.

## Related skills
`authentication-security` for the login itself. `xss-prevention`, because `HttpOnly` limits the damage of XSS but does not remove it. `cors-configuration` for requests with credentials from other origins. `https-and-tls`, which must be in place first.

## Limits
Flags and timeouts do not help once a device itself is taken over. This skill does not cover single sign on protocols in depth.
