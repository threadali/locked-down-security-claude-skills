---
name: authentication-security
description: Login, signup and password reset built or reviewed so accounts cannot be taken over. Covers password hashing with argon2id or bcrypt, password rules, two factor login and passkeys, reset and email change flows, user enumeration, JWT and OAuth mistakes. Use when building or reviewing a login system, when asked how to store passwords, add 2FA or MFA, build a forgot password flow, verify a JWT signature, or when an audit reports weak authentication, user enumeration or account takeover risk.
metadata:
  version: 1.0.0
---

# Authentication security

Account takeover rarely comes from a broken cipher. It comes from a reset link that never expires, a login that says which emails exist, a token nobody checks. This skill goes through each flow where an account can change hands.

**Source.** The login review the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on every app before it takes real users.

## Before you start (restate in four lines)
1. The flows that exist. Signup, login, logout, reset, email change, two factor, social login, API tokens.
2. What is home built and what comes from a framework or a provider.
3. Who the users are and what an account is worth to an attacker.
4. Whether to review, to fix or to build new.

## First choice. Do not build it
Use the framework's own authentication or a hosted identity provider when you can. Django, Laravel, Rails and Devise, ASP.NET Identity and the major providers have had years of attacks. Build only the parts they do not cover, and review those twice.

## Passwords
| Rule | Detail |
|---|---|
| Hash | argon2id (about 19 MiB memory, 2 passes) or bcrypt with a cost of 12 or more. Never MD5, SHA1 or plain SHA256. Never encryption you can reverse |
| Length | Minimum 8 with two factor, 12 or more without. Allow at least 64. Allow every character and spaces |
| Composition rules | None. No forced symbols, no forced change every 90 days. They make passwords worse |
| Breached passwords | Refuse passwords found in breach lists, at signup and at change |
| Upgrade | When the hash setting gets stronger, rehash at the user's next login |
| Compare | Use the library's verify function, which compares in constant time |

```python
from argon2 import PasswordHasher
ph = PasswordHasher()
stored = ph.hash(password)
ph.verify(stored, password)          # raises on mismatch
if ph.check_needs_rehash(stored):
    stored = ph.hash(password)
```
```php
$stored = password_hash($password, PASSWORD_ARGON2ID);
if (password_verify($password, $stored)) { /* ok */ }
```

## Login
- One answer for every failure. "Email or password is wrong". The same status and close to the same time whether or not the account exists.
- Limits per account and per address. See `rate-limiting-and-bot-protection`.
- A new session id at login. See `cookie-session-security`.
- Tell the user by email about a login from a new device.
- Log every success and failure with time, account and address. Never log the password.

## Two factor login
| Method | Strength | Note |
|---|---|---|
| Passkey or security key | Best. Cannot be phished | Offer it first where you can |
| Authenticator app code | Good | Limit code tries, accept each code once |
| Email code | Fair | Only as strong as the mailbox |
| SMS code | Weakest | Numbers get moved to another SIM. Better than nothing |

Give recovery codes once at setup, stored hashed. Turning two factor off, or recovering without it, is the weakest point. Make it need the password and a waiting time or a second proof. Require two factor for every admin.

## Password reset
1. The form answers the same for every email. "If the address is registered, we sent a link."
2. The token is at least 128 bits from the secure random source, stored hashed, valid for 15 to 60 minutes, usable once.
3. Build the link from your configured site address. Never from the `Host` header of the request, which an attacker controls.
4. Using the link does not log the user in until the new password is set.
5. After the change, end every other session and email the user that it happened.
6. A security question is not a second proof. Remove them.

Email change works the same way. Confirm at the new address, tell the old one, and ask for the password first.

## Tokens and JWT
| Check | Why |
|---|---|
| Fix the algorithm in code | Never read it from the token. Refuse `none` |
| Verify the signature, then read the claims | A decoded token is not a verified one |
| Check `exp`, `iss` and `aud` | An expired token, or one issued for another service, is refused |
| Short life, 15 minutes or less | A JWT cannot be taken back once issued |
| Refresh tokens rotate and can be revoked | A stolen one stops working at the next use |
| Nothing secret in the payload | It is only encoded, anyone can read it |
| A long random signing key, from the environment | A short key can be guessed offline |

## Social login and OAuth
Use the authorization code flow with PKCE. Check the `state` value on return. Compare redirect addresses exactly with a registered list. Link a social account to an existing one only when the provider says the email is verified, or the linking becomes a takeover path.

## Find user enumeration
Signup, login, reset and "is this name taken" each can tell an attacker which accounts exist. Compare the text, the status and the timing of the answers for a known and an unknown email. Where a difference cannot be avoided, as on signup, rate limit it and add a challenge.

## Rules that matter
- No secret, token or password ever goes into an address, a log or an analytics event.
- Admin and staff logins get stricter rules than customers. Two factor, shorter sessions, no shared accounts.
- Default accounts and test users are removed before launch.
- Test with accounts you created. Never try a login on someone else's account.

## Check your work
A table with every flow and, for each, the tests run. Wrong password gives the same answer as unknown user. A reset link works once and not after an hour. An old session dies after a password change. A token with a changed payload or the `none` algorithm is refused. Six wrong logins trip the limit.

## Output format
1. Flow table. Flow, how it works now, holes found, level.
2. Fixes, worst first, with code.
3. Settings chosen. Hash and cost, limits, token lifetimes, two factor methods.
4. The test results above.
5. Not reviewed, and open decisions for the owner.

## Related skills
`cookie-session-security` for what happens after login. `access-control-review` for what a logged in user may do. `rate-limiting-and-bot-protection` for limits. `api-security` for keys and tokens on an API.

## Limits
This covers common web login flows. Enterprise single sign on, hardware backed keys and identity proofing need their own review.
