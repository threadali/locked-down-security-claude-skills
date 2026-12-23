# A leaky site, before and after

This pack ships a small made up site with the security mistakes we meet most often, and the same site fixed. It runs on your own machine only, so you can try every check script without touching a real site. All output on this page is real and unedited.

## Start the demo site

```
python docs/examples/demo_server.py --mode leaky
```

It listens on `http://127.0.0.1:8791/` and makes up every file it serves. Nothing is read from your disk. The other modes are `fixed`, `wordpress` and `wordpress-fixed`.

## The outside check, before

```
python skills/website-security-audit/scripts/site_check.py http://127.0.0.1:8791/ --authorized
```

```
Security check: http://127.0.0.1:8791/ (status 200)

SKIP  Transport      Local address, so HTTPS, the redirect and HSTS are not checked
FAIL  Headers        No Content-Security-Policy, so an injected script runs with nothing to stop it
WARN  Headers        No X-Content-Type-Options: nosniff, so a browser may guess a file type
FAIL  Headers        Nothing stops another site from framing this page (clickjacking)
WARN  Headers        No Referrer-Policy
INFO  Headers        No Permissions-Policy. Add one that switches off camera, microphone and location if the site does not use them
WARN  Disclosure     Headers name the software and version (Server: Apache/2.4.41 (Ubuntu), X-Powered-By: PHP/7.4.3)
FAIL  Cookies        Cookie session_id is missing HttpOnly, SameSite
INFO  Markup         1 of 1 script(s) from other hosts have no integrity attribute. First: https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js
FAIL  Errors         The error page shows a stack trace or a server path
FAIL  Exposed files  Git repository is public at /.git/HEAD
FAIL  Exposed files  Git config is public at /.git/config
FAIL  Exposed files  Environment file is public at /.env
FAIL  Exposed files  Database dump is public at /backup.sql
FAIL  Exposed files  phpinfo page is public at /phpinfo.php
WARN  Exposed files  Dependency lock file is public at /package-lock.json
FAIL  CORS           The server trusts any origin and allows credentials, so another site can read a logged in user's data
INFO  Disclosure     No security.txt, so a researcher who finds a hole has nowhere to report it

0 pass, 4 warn, 10 fail, 3 info, 1 skipped
Fix first:
  1. [Exposed files] Block /.git/HEAD on the server, then treat anything in it as leaked
  2. [Exposed files] Block /.git/config on the server, then treat anything in it as leaked
  3. [Exposed files] Block /.env on the server, then treat anything in it as leaked
  4. [Exposed files] Block /backup.sql on the server, then treat anything in it as leaked
  5. [Exposed files] Block /phpinfo.php on the server, then treat anything in it as leaked
```

Ten fails. Five of them are files that hand an attacker the database password or the whole source code. Those come first. The missing headers matter, but they come after.

## What was changed

| Finding | Fix in the fixed mode | Skill |
|---|---|---|
| `.git`, `.env`, `backup.sql`, `phpinfo.php` and the lock file are public | They are no longer served. On a real site you would also rotate every secret they held | `website-security-audit`, `secrets-scan`, `server-hardening` |
| The server trusts any origin with credentials | No CORS headers for unknown origins | `cors-configuration` |
| The session cookie has no flags | `HttpOnly` and `SameSite=Lax`. On HTTPS also `Secure` | `cookie-session-security` |
| The error page prints a stack trace with a server path | A plain 404 page | `server-hardening` |
| No policy, no framing protection, no `nosniff`, no referrer policy | Five headers and a policy with an exact script path | `security-headers`, `content-security-policy` |
| Server and PHP versions in the headers | Removed | `server-hardening` |
| The outside script has no integrity hash | An `integrity` attribute | `content-security-policy` |
| Nowhere to report a hole | A `security.txt` with Contact and Expires | `website-security-audit` |

## The outside check, after

```
python docs/examples/demo_server.py --mode fixed
python skills/website-security-audit/scripts/site_check.py http://127.0.0.1:8791/ --authorized
```

```
Security check: http://127.0.0.1:8791/ (status 200)

SKIP  Transport      Local address, so HTTPS, the redirect and HSTS are not checked
PASS  Headers        Content-Security-Policy is set with no obvious gaps
PASS  Headers        X-Content-Type-Options is nosniff
PASS  Headers        Framing is limited, so the page cannot be loaded inside another site
PASS  Headers        Referrer-Policy is strict-origin-when-cross-origin
PASS  Headers        Permissions-Policy is set
PASS  Disclosure     No software version in the response headers
PASS  Cookies        Cookie session_id has HttpOnly and SameSite. Secure is not checked over plain HTTP
PASS  Errors         The error page shows no stack trace and no server path (status 404)
PASS  Exposed files  None of the 18 files that should never be public is reachable
PASS  CORS           A made up origin is not trusted
PASS  Disclosure     security.txt is present with Contact and Expires

11 pass, 0 warn, 0 fail, 0 info, 1 skipped
```

The transport checks are skipped because the demo runs on a local address without a certificate. On a real domain the script also checks the redirect, the certificate and HSTS.

## The headers, before and after

```
Security headers: http://127.0.0.1:8791/

SKIP  Strict-Transport-Security    Only counts on HTTPS. This page was read over HTTP or from a file with no scheme
FAIL  Content-Security-Policy      Missing. An injected script runs with nothing to stop it
FAIL  X-Content-Type-Options       Missing. A browser may run an upload as a script
FAIL  Framing                      Missing. Another site can load this page in a frame and trick a click
WARN  Referrer-Policy              Missing. The browser default applies
WARN  Permissions-Policy           Missing. Any script on the page may ask for the camera, the microphone or the location
INFO  Cross-Origin-Opener-Policy   Not set. Worth adding on apps with logins. Test first, it can break popups and embeds
INFO  Cross-Origin-Resource-Policy Not set. Worth adding on apps with logins. Test first, it can break popups and embeds
WARN  Disclosure                   Names the software and version (x-powered-by: PHP/7.4.3, server: Apache/2.4.41 (Ubuntu))

0 pass, 3 warn, 3 fail

Lines to add (plain). The policy line is a strict starting point, test it in report only mode first:
  Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
```

```
Security headers: http://127.0.0.1:8791/

SKIP  Strict-Transport-Security    Only counts on HTTPS. This page was read over HTTP or from a file with no scheme
PASS  Content-Security-Policy      Set with no obvious gaps
PASS  X-Content-Type-Options       nosniff
PASS  Framing                      frame-ancestors is set in the policy
PASS  Referrer-Policy              strict-origin-when-cross-origin
PASS  Permissions-Policy           camera=(), microphone=(), geolocation=()
INFO  Cross-Origin-Opener-Policy   Not set. Worth adding on apps with logins. Test first, it can break popups and embeds
INFO  Cross-Origin-Resource-Policy Not set. Worth adding on apps with logins. Test first, it can break popups and embeds

5 pass, 0 warn, 0 fail
```

## The policy of the fixed site

```
python skills/content-security-policy/scripts/csp_check.py --url http://127.0.0.1:8791/
```

```
Policy: default-src 'self'; script-src 'self' https://cdn.jsdelivr.net/npm/jquery@3.7.1/; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'

INFO  script-src                 A host list works but is easy to get wrong. A nonce with 'strict-dynamic' is stronger and shorter
INFO  reporting                  No report address, so you will not hear when the policy blocks something real
INFO  upgrade-insecure-requests  Not set. Add it if old pages still link files over http
PASS  policy                     No gap found by these checks

0 fail, 0 warn, 3 info
```

## The transport check on a real host

The demo has no certificate, so this one runs against `example.com`, the domain reserved for examples.

```
python skills/https-and-tls/scripts/tls_check.py example.com
```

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

## A WordPress site, before and after

```
python docs/examples/demo_server.py --mode wordpress
python skills/wordpress-hardening/scripts/wp_check.py http://127.0.0.1:8791/ --authorized
```

```
WordPress check: http://127.0.0.1:8791/

WARN  Version        The home page names the WordPress version (6.1.1)
WARN  Version        /readme.html is public and confirms the install
INFO  Plugins        2 plugin(s) visible in the page source (contact-form-7, elementor). Check each for updates
WARN  Plugins        3 plugin or theme file(s) carry a version number in the address
WARN  Users          The REST API lists 2 user name(s) to anyone
WARN  Users          /?author=1 redirects to an author page, which reveals a login name
WARN  Login          xmlrpc.php answers. It lets an attacker try many passwords in one request
INFO  Login          The login page is at the default address. Make sure attempts are limited and admins use two step login
FAIL  Exposed files  The debug log is public at /wp-content/debug.log
FAIL  Exposed files  A backup of wp-config.php is public at /wp-config.php.bak
FAIL  Exposed files  The git repository is public at /.git/HEAD
WARN  Exposed files  /wp-content/uploads/ shows a file listing
WARN  Headers        Missing security headers (x-content-type-options, content-security-policy, referrer-policy, framing protection)

0 pass, 8 warn, 3 fail, 2 info
Fix first:
  1. [Exposed files] Delete or block /wp-content/debug.log and change every password in it
  2. [Exposed files] Delete or block /wp-config.php.bak and change every password in it
  3. [Exposed files] Delete or block /.git/HEAD and change every password in it
  4. [Version] Remove the generator tag and keep core updated
  5. [Version] Delete readme.html or block it
Not seen from outside: user roles, password strength, file permissions, malware, plugin holes. See the skill for those.
```

After removing the leftovers, blocking `xmlrpc.php`, closing the users endpoint and setting the headers.

```
WordPress check: http://127.0.0.1:8791/

PASS  Version        No WordPress version in the home page generator tag
INFO  Plugins        1 plugin(s) visible in the page source (contact-form-7). Check each for updates
PASS  Users          The REST API does not list users to visitors (status 401)
PASS  Users          /?author=1 does not reveal a login name
PASS  Login          xmlrpc.php is blocked or absent (status 403)
INFO  Login          The login page is at the default address. Make sure attempts are limited and admins use two step login
PASS  Exposed files  No debug log, config copy or git folder is public
PASS  Headers        The main security headers are set

6 pass, 0 warn, 0 fail, 2 info
Not seen from outside: user roles, password strength, file permissions, malware, plugin holes. See the skill for those.
```

## A leaky project folder

The second demo is a small made up project. Its keys are fake and are put together by the script, so no real looking secret sits in this repository.

```
python docs/examples/make_leaky_app.py tmp/leaky-app
python skills/secrets-scan/scripts/secret_scan.py tmp/leaky-app
```

```
Secret scan: tmp/leaky-app (7 files read)

WARN  Secret in an env file (MAIL_PASSWORD)    Wint... (15 characters)    .env:2
WARN  Secret in an env file (API_TOKEN)        0A1b... (30 characters)    .env:3
FAIL  Password in a connection address         Tr0u... (17 characters)    config.py:2
FAIL  Stripe live key                          sk_l... (32 characters)    config.py:3
FAIL  AWS access key id                        AKIA... (20 characters)    config.py:4
WARN  .gitignore has no rule for .env files

3 likely secret(s), 2 to look at, 1 note(s)
A secret that reached a shared repository is leaked. Rotate it first, then remove it from the code.
```

```
python skills/code-security-review/scripts/code_scan.py tmp/leaky-app
```

```
Code scan: tmp/leaky-app (4 source files read)

HIGH   Cross site scripting (1). Request data printed without escaping
         plugin/shop-export.php:6  echo "Exported " . $_GET["status"];
HIGH   Injection (1). Shell command. Pass a list of arguments and no shell
         app.py:21  subprocess.run("convert " + request.args["name"] + " out.png", shell=True)
HIGH   Injection (1). Query with a PHP variable inside. Use a prepared statement
         plugin/shop-export.php:5  $rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}orders WHERE status = '" . $_GET["status"] . "'" );
HIGH   Injection (1). SQL built from text. Check that no user input reaches it and switch to bound parameters
         app.py:8  cur.execute("SELECT * FROM orders WHERE customer = '%s'" % request.args["customer"])
HIGH   Transport (1). Certificate checking is switched off
         app.py:17  return requests.get(request.args["url"], verify=False).text
HIGH   Unsafe data (1). Loading this format can run code. Use JSON or a safe loader
         app.py:32  return pickle.loads(blob)
MEDIUM Configuration (2). Debug output on. Fine locally, a leak in production
         app.py:34  app.run(debug=True)
         config.py:1  DEBUG = True
MEDIUM Cross site scripting (1). Writes HTML from a value. Use text, or sanitize with a trusted library
         static/cart.js:2  document.getElementById("result").innerHTML = "Results for " + q;
MEDIUM Cryptography (1). Fast hash on a password or token. Use argon2id or bcrypt for passwords
         app.py:29  return hashlib.md5(password.encode()).hexdigest()
MEDIUM Cryptography (1). Guessable random source for a secret. Use the crypto random of the language
         app.py:25  token = str(random.randint(100000, 999999))
MEDIUM File access (1). File path from request data. Check for ../ and keep it inside one folder
         app.py:13  return send_file("/srv/invoices/" + request.args["file"])
MEDIUM Server side request (1). Server fetches an address from the request. Allow list the hosts
         app.py:17  return requests.get(request.args["url"], verify=False).text
MEDIUM WordPress (1). AJAX action. Its handler needs check_ajax_referer and current_user_can
         plugin/shop-export.php:2  add_action( "wp_ajax_nopriv_shop_export", "shop_export" );

14 lead(s), 6 high. Leads are lines to read, not proven holes. No lead for a file does not mean it is safe.
```

Each line is a lead for the reviewer. The `code-security-review` skill then follows the input to each of these lines and reports only what it can prove.
