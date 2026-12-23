---
name: api-security
description: API security review and hardening for REST and GraphQL APIs, built around the OWASP API Security Top 10. Checks object and function level authorization, authentication and token handling, over exposed fields, mass assignment, rate and resource limits, input schemas, webhooks, API keys and old versions left running. Use when building or reviewing an API, when asked to secure a REST or GraphQL API, check an API for BOLA or IDOR, design API keys or webhook signatures, or when an API security scan reports findings.
metadata:
  version: 1.0.0
---

# API security

An API has no screens to hide behind. Every field it returns and every id it accepts is in plain sight of anyone with the browser's network panel open. So the checks have to be on every single call.

**Source.** The API review the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on client back ends, in the order the holes are usually found.

## Before you start (restate in four lines)
1. The style. REST, GraphQL or both, and whether a specification file exists.
2. Who calls it. Your own front end, mobile apps, partners, the public.
3. How callers prove who they are. Session cookie, bearer token, API key.
4. The data and actions that matter most.

## Step 1. Get the full list of operations
From the router or the OpenAPI file, not from the documentation. Include old versions, internal and admin routes, health and debug endpoints, and for GraphQL every query and mutation. An endpoint nobody listed is an endpoint nobody checked.

## Step 2. Go through the checks
| Check | Ask | Fix |
|---|---|---|
| Object level authorization | Can caller B read or change A's object by changing an id? | Put the owner in every lookup. See `access-control-review` |
| Function level authorization | Can a normal user call an admin operation directly? | Deny by default, role check on the server per operation |
| Authentication | Are tokens verified fully, short lived and revocable? Is any route open by accident? | See `authentication-security`. A default that requires login |
| Property level exposure | Does the response hold fields the caller should not see? Password hash, internal flags, other users' emails | Build responses from an allow list per role. Never return the whole model |
| Mass assignment | Does a create or update accept fields such as `role`, `owner_id`, `price`, `verified`? | An allow list of writable fields per operation |
| Resource limits | Can one call ask for a million rows, a huge file or a deep nested query? | Maximum page size, body size, timeouts, query depth and cost limits |
| Rate limits | Can login, reset or an expensive call be repeated without end? | Per key, per account and per address limits. See `rate-limiting-and-bot-protection` |
| Business flows | Can a flow be automated to cause harm? Buying all stock, mass invites, coupon reuse | Limits per account, checks at each step, detection |
| Outgoing requests | Does the API fetch an address the caller gives? | SSRF rules in `injection-prevention` |
| Misconfiguration | Debug on, stack traces, open CORS, verbose errors, default credentials | Plain errors, an exact CORS list. See `cors-configuration` |
| Inventory | Are old versions, test hosts and forgotten endpoints still live? | Retire them. Same checks on every version that stays |
| Trust in other APIs | Is data from a partner or a webhook used without checks? | Validate it like user input |

## Step 3. Validate every input with a schema
Types, lengths, ranges, formats and enums, declared once and enforced before the handler runs. Refuse unknown fields. Pydantic, Zod, JSON Schema or the framework's serializers do this.
```python
class UpdateProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: constr(min_length=1, max_length=80)
    locale: Literal["en", "de", "fr"]
```
`extra="forbid"` is what turns a mass assignment attempt into a 422.

## Step 4. Shape the responses
- Return only named fields. Add a test that fails when a new model field shows up in a response by accident.
- The same error body for "not found" and "not yours".
- Errors carry a code and a short message. No stack trace, no query, no file path.
- `Cache-Control: no-store` on responses with personal data.
- Ids in addresses are random where you can. That is not access control, only less to guess.

## API keys
| Rule | Detail |
|---|---|
| Format | A prefix that names the key type, then at least 32 random bytes. A prefix lets scanners find leaked keys |
| Storage | Hashed, like a password. Show the key once at creation |
| Scope | Per key permissions, the smallest that works. Read only keys exist |
| Transport | In the `Authorization` header. Never in the address, where logs and referrers keep it |
| Rotation | Users can create a second key, switch, and revoke the first. Keys can expire |
| Use from a browser | A key in front end code is public. Use a session or a back end proxy |

## Webhooks
Incoming. Check the sender's signature over the raw body with a constant time compare, refuse old timestamps to stop replays, and handle each event id once. Outgoing. Sign your own, let the receiver rotate the secret, and treat the target address with the SSRF rules.
```python
expected = hmac.new(secret, timestamp.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(expected, received) or abs(time.time() - int(timestamp)) > 300:
    return Response(status=400)
```

## GraphQL extras
- Authorization in the resolvers or the data layer, per field and object. One check at the gateway is not enough.
- Limit query depth, complexity and batch size. Limit aliases, which let one request try a thousand passwords.
- Switch introspection and the playground off in production unless the API is public by design.
- Do not echo suggestions for mistyped fields to anonymous callers.

## Rules that matter
- Every check is on the server and on every call.
- Test with your own accounts and keys in a test setup.
- Retiring a version or an endpoint that someone may still call waits for the owner's yes, with a notice period.
- Log who called what, with the key or user id. Never log the key or the token itself.

## Check your work
For each operation, three requests. No credentials, the wrong user's credentials, and a body with extra fields. Expect 401, 404 or 403, and 422. Then one oversized request, a page size of a million, and expect a cap. Keep these as automated tests.

## Output format
1. Operation list with authentication and the authorization rule per operation.
2. Findings by check, worst first, each with the request that shows it.
3. Fixes. Code, schema and config.
4. Key and webhook design, if in scope.
5. Not checked. Versions, hosts or operations left out.

## Related skills
`access-control-review` and `authentication-security` for the two biggest areas. `cors-configuration` for browser callers. `rate-limiting-and-bot-protection` for limits. `threat-model` before designing a new API.

## Limits
This is a review by reading and by ordinary requests with your own accounts. It is not a fuzzing run and does not cover gRPC or message queues in depth.
