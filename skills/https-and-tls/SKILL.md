---
name: https-and-tls
description: HTTPS set up properly so there are no certificate warnings, no mixed content and no way to push a visitor back to HTTP. Covers certificates and renewal, redirects, TLS versions and ciphers, HSTS and mixed content, with a script that checks a host's certificate, TLS versions, redirect and HSTS. Use when a site shows Not secure or a certificate error, when an SSL or TLS scan gives a poor grade, when moving a site from HTTP to HTTPS, when a certificate is about to expire, or when asked about TLS 1.0, HSTS, mixed content or Let's Encrypt.
metadata:
  version: 1.0.0
---

# HTTPS and TLS

HTTPS is the base everything else stands on. A login cookie, a security header or a payment form means nothing if the connection can be read or changed on the way.

**Source.** The transport checklist the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on every site move and every launch.

## Before you start (restate in three lines)
1. The host names in use, with and without `www`, and every subdomain.
2. Where TLS ends. The web server, a load balancer or a CDN.
3. How certificates are issued and renewed today.

## Check the host
```
python scripts/tls_check.py example.com
python scripts/tls_check.py example.com --warn-days 30 --json
```
Real output.

```
TLS check: example.com:443

PASS  Certificate is trusted and matches example.com
PASS  Best version offered to this machine is TLSv1.3 with TLS_AES_256_GCM_SHA384
PASS  Certificate from SSL Corporation ends on 2027-02-22, 61 day(s) from now
INFO  Certificate covers 2 name(s). First: example.com, *.example.com
WARN  TLS 1.0 is still accepted (the server answered with TLSv1). It is retired. Switch it off unless very old devices must connect
WARN  TLS 1.1 is still accepted (the server answered with TLSv1.1). It is retired. Switch it off unless very old devices must connect
PASS  TLS 1.2 is accepted
PASS  TLS 1.3 is accepted
FAIL  Port 80 answers 200 and does not redirect to HTTPS
FAIL  No Strict-Transport-Security header on the HTTPS answer

5 pass, 2 warn, 2 fail, 0 skipped
```
If the machine's own TLS library refuses old versions, the script says not checked and does not guess.

## The order of work
1. **Certificate.** Valid, covers every name in use, full chain sent, renewed by a machine and not by a calendar reminder. Free certificates from Let's Encrypt with an ACME client such as certbot or the host's built in tool are fine for almost every site.
2. **Redirect.** Every HTTP address answers with one 301 to the same path on HTTPS. Then one more hop at most to the chosen host name.
3. **Mixed content.** No file on an HTTPS page loads over HTTP. Fix the links in templates and in the database. `upgrade-insecure-requests` in the policy is a stopgap for old content.
4. **Versions.** TLS 1.2 and 1.3 on. TLS 1.0, 1.1 and SSL 3 off.
5. **HSTS.** Last, and in steps. See `security-headers` for the rollout.
6. **Renewal alarm.** A check that warns at 21 days left. The script exits cleanly in a scheduled job with `--json`.

## Server settings
Nginx.
```nginx
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://example.com$request_uri;
}
server {
    listen 443 ssl;
    http2 on;
    server_name example.com;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_tickets off;
    ssl_stapling on;
    ssl_stapling_verify on;
}
```
Apache.
```apache
<VirtualHost *:80>
    ServerName example.com
    Redirect permanent / https://example.com/
</VirtualHost>
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLHonorCipherOrder off
```
For cipher lists use the intermediate profile of the Mozilla SSL Configuration Generator and do not write your own. Behind a CDN, set the minimum TLS version in the CDN panel, and set the link between CDN and origin to full strict mode so that leg is checked too.

## Certificate problems and their causes
| Symptom | Cause | Fix |
|---|---|---|
| Works in a browser, fails in curl or on Android | The intermediate certificate is not sent | Install the full chain file |
| Name mismatch | The certificate lacks `www` or a subdomain | Reissue with every name |
| Expired | Renewal job failed silently | Fix the job, add the alarm |
| Not secure with a padlock missing | Mixed content | Fix the links |
| Redirect loop after a CDN was added | CDN talks HTTP to the origin while the origin forces HTTPS | Full strict mode at the CDN |
| WordPress loops or mixes | Site address still starts with http, or the proxy header is not trusted | Set both addresses to https and honour `X-Forwarded-Proto` |

## Rules that matter
- Redirect before HSTS. HSTS on a site with HTTP only parts locks visitors out.
- Never switch off certificate checking in code to make an error go away.
- The private key stays on the server. It is never emailed, committed or pasted into a chat.
- Check every host name. The bare domain, `www` and each subdomain can differ.

## Check your work
Run the script on each host name. Load the site with the browser console open and see no mixed content warnings. Request `http://` addresses of three deep pages and see one 301 each to the same path.

## Output format
1. Script output per host name, before.
2. What was changed and where. Certificate, redirect, versions, mixed content links.
3. Script output after.
4. How renewal works now and who gets the alarm.
5. Left open, such as HSTS steps still to come.

## Related skills
`security-headers` for HSTS and the rest. `cookie-session-security` for the `Secure` flag, which only makes sense once this is done. `server-hardening` for the rest of the server.

## Limits
The script tests from one machine with that machine's TLS library. It does not list every cipher or test every known protocol attack. For a full grade use a dedicated TLS test service on a host you own.
