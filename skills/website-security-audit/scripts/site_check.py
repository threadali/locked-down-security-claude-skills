"""Passive security check of a website you own. Standard library only.

    python site_check.py https://example.com/
    python site_check.py https://example.com/ --authorized
    python site_check.py https://example.com/ --authorized --json

Without --authorized it reads one page and judges its headers, cookies and markup.
With --authorized it also asks for a short list of files that should never be public,
sends one request with a made up Origin header and reads the 404 page and security.txt.
It sends ordinary GET requests only. No payloads, no logins, no guessing of passwords.
It never prints the content of a file it finds, only that the file is there.
"""
import argparse
import json
import re
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "site-check/1.0 (passive security check run by the site owner)"
LOOPBACK = ("127.0.0.1", "localhost", "::1")

# path, what a real hit looks like, label, level
EXPOSED = [
    ("/.git/HEAD", rb"^(ref: refs/|[0-9a-f]{40}\s*$)", "Git repository", "FAIL"),
    ("/.git/config", rb"\[core\]|\[remote ", "Git config", "FAIL"),
    ("/.env", rb"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", "Environment file", "FAIL"),
    ("/.env.production", rb"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", "Environment file", "FAIL"),
    ("/wp-config.php.bak", rb"DB_PASSWORD|DB_NAME", "WordPress config backup", "FAIL"),
    ("/config.php.bak", rb"<\?php", "PHP config backup", "FAIL"),
    ("/backup.sql", rb"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", "Database dump", "FAIL"),
    ("/dump.sql", rb"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", "Database dump", "FAIL"),
    ("/backup.zip", rb"^PK\x03\x04", "Backup archive", "FAIL"),
    ("/phpinfo.php", rb"phpinfo\(\)|PHP Version", "phpinfo page", "FAIL"),
    ("/.htpasswd", rb"(?m)^[^:\s<]+:\$?[A-Za-z0-9./$]{10,}", "Password file", "FAIL"),
    ("/id_rsa", rb"BEGIN (RSA |OPENSSH )?PRIVATE KEY", "Private key", "FAIL"),
    ("/server-status", rb"Apache Server Status", "Apache status page", "WARN"),
    ("/.DS_Store", rb"^\x00\x00\x00\x01Bud1", "macOS folder index", "WARN"),
    ("/docker-compose.yml", rb"(?m)^services:", "Docker compose file", "WARN"),
    ("/composer.lock", rb'"packages"\s*:', "Dependency lock file", "WARN"),
    ("/package-lock.json", rb'"lockfileVersion"', "Dependency lock file", "WARN"),
    ("/.npmrc", rb"(?m)^(registry|//[^:]+:_authToken|@[a-z0-9_-]+:registry)", "npm config", "WARN"),
]
TRACE = re.compile(rb"Traceback \(most recent call last\)|at Object\.<anonymous>|node_modules/|"
                   rb"Fatal error</b>|Stack trace:|java\.[a-z]+\.[A-Za-z]+Exception|SQLSTATE\[|"
                   rb"Warning</b>:|/var/www/|[A-Z]:\\\\(inetpub|xampp|wamp)")

results = []


def add(level, group, text, fix=""):
    results.append({"level": level, "group": group, "text": text, "fix": fix})


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch(url, timeout, headers=None, limit=200000):
    """One GET, no redirect following. Returns status, list of header pairs, body, error text."""
    req = urllib.request.Request(url, headers=dict({"User-Agent": UA, "Accept": "*/*"}, **(headers or {})))
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.getheaders(), r.read(limit), ""
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit)
        except Exception:
            body = b""
        return e.code, list(e.headers.items()), body, ""
    except ssl.SSLCertVerificationError as e:
        return 0, [], b"", "certificate " + str(getattr(e, "verify_message", e))
    except Exception as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, ssl.SSLCertVerificationError):
            return 0, [], b"", "certificate " + str(getattr(reason, "verify_message", reason))
        return 0, [], b"", str(reason)


def get(headers, name):
    return [v for k, v in headers if k.lower() == name.lower()]


def first(headers, name):
    found = get(headers, name)
    return found[0] if found else ""


def follow(url, timeout):
    """Follow up to five redirects by hand so each hop is seen."""
    hops = []
    for _ in range(6):
        status, headers, body, err = fetch(url, timeout)
        hops.append((url, status))
        loc = first(headers, "Location")
        if status in (301, 302, 303, 307, 308) and loc:
            url = urllib.parse.urljoin(url, loc)
            continue
        return url, status, headers, body, err, hops
    return url, status, headers, body, "too many redirects", hops


def check_transport(start, final, headers, hops, timeout):
    host = urllib.parse.urlsplit(final).hostname or ""
    if host in LOOPBACK:
        add("SKIP", "Transport", "Local address, so HTTPS, the redirect and HSTS are not checked")
        return
    if not final.startswith("https://"):
        add("FAIL", "Transport", "The page is served over plain HTTP", "Serve the site over HTTPS and redirect HTTP to it")
        return
    add("PASS", "Transport", "The page is served over HTTPS with a certificate this machine trusts")
    plain = "http://" + urllib.parse.urlsplit(final).netloc + "/"
    status, h, _, err = fetch(plain, timeout)
    loc = first(h, "Location")
    if err:
        add("INFO", "Transport", "Port 80 did not answer (%s). Fine if it is closed on purpose" % err[:60])
    elif status in (301, 308) and loc.startswith("https://"):
        add("PASS", "Transport", "HTTP redirects to HTTPS with a permanent redirect")
    elif status in (302, 303, 307) and loc.startswith("https://"):
        add("WARN", "Transport", "HTTP redirects to HTTPS with a temporary redirect (%d)" % status, "Use a 301 or 308")
    else:
        add("FAIL", "Transport", "HTTP does not redirect to HTTPS (status %d)" % status, "Redirect every HTTP request to HTTPS")
    hsts = first(headers, "Strict-Transport-Security")
    m = re.search(r"max-age=(\d+)", hsts, re.I)
    if not hsts:
        add("FAIL", "Transport", "No Strict-Transport-Security header, so a first visit can be downgraded to HTTP",
            "Send Strict-Transport-Security: max-age=31536000 once every page works on HTTPS")
    elif not m or int(m.group(1)) < 15552000:
        add("WARN", "Transport", "HSTS max-age is under six months (%s)" % hsts, "Raise max-age to 31536000")
    else:
        add("PASS", "Transport", "HSTS is set (%s)" % hsts)


def check_headers(headers):
    csp = first(headers, "Content-Security-Policy")
    ro = first(headers, "Content-Security-Policy-Report-Only")
    if not csp:
        add("WARN" if ro else "FAIL", "Headers",
            "Content-Security-Policy is in report only mode, so nothing is blocked yet" if ro else
            "No Content-Security-Policy, so an injected script runs with nothing to stop it",
            "Add a policy. Start in report only mode and tighten it")
    else:
        weak = []
        script = re.search(r"(?:^|;)\s*script-src([^;]*)", csp, re.I) or re.search(r"(?:^|;)\s*default-src([^;]*)", csp, re.I)
        src = script.group(1) if script else ""
        if "'unsafe-inline'" in src and not re.search(r"'nonce-|'sha(256|384|512)-", src):
            weak.append("scripts allow 'unsafe-inline'")
        if "'unsafe-eval'" in src:
            weak.append("scripts allow 'unsafe-eval'")
        if re.search(r"(^|\s)(\*|https?:)(\s|$)", src):
            weak.append("scripts allow any host")
        if not re.search(r"object-src\s+'none'", csp, re.I) and not re.search(r"default-src\s+'none'", csp, re.I):
            weak.append("no object-src 'none'")
        if "base-uri" not in csp.lower():
            weak.append("no base-uri")
        if weak:
            add("WARN", "Headers", "Content-Security-Policy is set but weak. " + ", ".join(weak), "Tighten the policy")
        else:
            add("PASS", "Headers", "Content-Security-Policy is set with no obvious gaps")
    if first(headers, "X-Content-Type-Options").lower().strip() == "nosniff":
        add("PASS", "Headers", "X-Content-Type-Options is nosniff")
    else:
        add("WARN", "Headers", "No X-Content-Type-Options: nosniff, so a browser may guess a file type", "Send X-Content-Type-Options: nosniff")
    if first(headers, "X-Frame-Options") or "frame-ancestors" in csp.lower():
        add("PASS", "Headers", "Framing is limited, so the page cannot be loaded inside another site")
    else:
        add("FAIL", "Headers", "Nothing stops another site from framing this page (clickjacking)",
            "Send frame-ancestors 'self' in the policy, plus X-Frame-Options: SAMEORIGIN for old browsers")
    ref = first(headers, "Referrer-Policy").lower()
    if not ref:
        add("WARN", "Headers", "No Referrer-Policy", "Send Referrer-Policy: strict-origin-when-cross-origin")
    elif "unsafe-url" in ref or ref.strip() == "no-referrer-when-downgrade":
        add("WARN", "Headers", "Referrer-Policy leaks full addresses to other sites (%s)" % ref, "Use strict-origin-when-cross-origin")
    else:
        add("PASS", "Headers", "Referrer-Policy is %s" % ref)
    if first(headers, "Permissions-Policy"):
        add("PASS", "Headers", "Permissions-Policy is set")
    else:
        add("INFO", "Headers", "No Permissions-Policy. Add one that switches off camera, microphone and location if the site does not use them")
    leaks = []
    server = first(headers, "Server")
    if re.search(r"\d+\.\d+", server):
        leaks.append("Server: " + server)
    for name in ("X-Powered-By", "X-AspNet-Version", "X-Generator"):
        if first(headers, name):
            leaks.append(name + ": " + first(headers, name))
    if leaks:
        add("WARN", "Disclosure", "Headers name the software and version (%s)" % ", ".join(leaks), "Remove or shorten these headers")
    else:
        add("PASS", "Disclosure", "No software version in the response headers")


def check_cookies(headers, https):
    cookies = get(headers, "Set-Cookie")
    if not cookies:
        add("INFO", "Cookies", "The page sets no cookie for an anonymous visit. Check again after a login")
        return
    for c in cookies:
        name = c.split("=", 1)[0].strip()
        flags = c.lower()
        missing = []
        if https and not re.search(r";\s*secure", flags):
            missing.append("Secure")
        if not re.search(r";\s*httponly", flags):
            missing.append("HttpOnly")
        if not re.search(r";\s*samesite=", flags):
            missing.append("SameSite")
        looks_session = bool(re.search(r"sess|sid|auth|token|login|jwt|wordpress_logged", name, re.I))
        if missing:
            add("FAIL" if looks_session and "SameSite" != ", ".join(missing) else "WARN", "Cookies",
                "Cookie %s is missing %s" % (name, ", ".join(missing)), "Set the missing flags on " + name)
        else:
            add("PASS", "Cookies", "Cookie %s has %sHttpOnly and SameSite%s" % (
                name, "Secure, " if https else "", "" if https else ". Secure is not checked over plain HTTP"))


def check_markup(final, body):
    text = body.decode("utf-8", "replace")
    if final.startswith("https://"):
        mixed = re.findall(r"<(?:script|img|iframe|link|source|video|audio)\b[^>]*?(?:src|href)=[\"'](http://[^\"']+)", text, re.I)
        mixed = [m for m in mixed if "w3.org" not in m]
        if mixed:
            add("WARN", "Markup", "%d file(s) load over plain HTTP on an HTTPS page. First: %s" % (len(mixed), mixed[0][:70]), "Load every file over HTTPS")
    host = urllib.parse.urlsplit(final).netloc
    outside = [t for t in re.findall(r"<script\b[^>]*\bsrc=[\"'](?:https?:)?//[^\"']+[\"'][^>]*>", text, re.I) if host not in t]
    bare = [t for t in outside if "integrity=" not in t.lower()]
    if bare:
        src = re.search(r"src=[\"']([^\"']+)", bare[0]).group(1)
        add("INFO", "Markup", "%d of %d script(s) from other hosts have no integrity attribute. First: %s" % (len(bare), len(outside), src[:70]))
    for form in re.findall(r"<form\b[^>]*>", text, re.I):
        if re.search(r"action=[\"']http://", form, re.I):
            add("FAIL", "Markup", "A form posts to a plain HTTP address", "Post forms to HTTPS only")
            break
    gen = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", text, re.I)
    if gen and re.search(r"\d", gen.group(1)):
        add("WARN", "Disclosure", "The page names its software and version (%s)" % gen.group(1)[:50], "Remove the generator tag")


def check_probes(final, timeout):
    base = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(final))
    rnd = "/zz-not-here-" + secrets.token_hex(6)
    status, _, body, _ = fetch(base + rnd, timeout)
    soft = status == 200
    if soft:
        add("INFO", "Errors", "A made up address answers 200, so every file hit below was confirmed by its content")
    if TRACE.search(body or b""):
        add("FAIL", "Errors", "The error page shows a stack trace or a server path", "Show a plain error page and log the detail on the server")
    else:
        add("PASS", "Errors", "The error page shows no stack trace and no server path (status %d)" % status)
    hits = 0
    for path, sign, label, level in EXPOSED:
        status, h, body, _ = fetch(base + path, timeout, limit=4096)
        if status == 200 and re.search(sign, body or b""):
            hits += 1
            add(level, "Exposed files", "%s is public at %s" % (label, path),
                "Block %s on the server, then treat anything in it as leaked" % path)
    if not hits:
        add("PASS", "Exposed files", "None of the %d files that should never be public is reachable" % len(EXPOSED))
    probe = "https://cors-probe.invalid"
    status, h, _, _ = fetch(final, timeout, headers={"Origin": probe})
    acao = first(h, "Access-Control-Allow-Origin")
    creds = first(h, "Access-Control-Allow-Credentials").lower() == "true"
    if acao == probe and creds:
        add("FAIL", "CORS", "The server trusts any origin and allows credentials, so another site can read a logged in user's data",
            "Answer only origins on an allow list")
    elif acao == probe:
        add("WARN", "CORS", "The server repeats back any Origin it is sent", "Answer only origins on an allow list")
    elif acao == "*":
        add("INFO", "CORS", "Access-Control-Allow-Origin is *. Fine for public data only")
    else:
        add("PASS", "CORS", "A made up origin is not trusted")
    status, _, body, _ = fetch(base + "/.well-known/security.txt", timeout, limit=8192)
    text = (body or b"").decode("utf-8", "replace")
    if status == 200 and re.search(r"(?mi)^Contact:", text):
        if re.search(r"(?mi)^Expires:", text):
            add("PASS", "Disclosure", "security.txt is present with Contact and Expires")
        else:
            add("WARN", "Disclosure", "security.txt has no Expires line", "Add an Expires date under one year away")
    else:
        add("INFO", "Disclosure", "No security.txt, so a researcher who finds a hole has nowhere to report it")


def main():
    ap = argparse.ArgumentParser(description="Passive security check of a website you own.")
    ap.add_argument("url", help="address of the page to check, with http or https")
    ap.add_argument("--authorized", action="store_true",
                    help="you own this site or hold written permission. Also checks exposed files, CORS, the error page and security.txt")
    ap.add_argument("--timeout", type=float, default=10, help="seconds to wait per request (default 10)")
    ap.add_argument("--json", action="store_true", help="print the results as JSON")
    ap.add_argument("--strict", action="store_true", help="exit with code 1 when any check fails")
    a = ap.parse_args()
    if not re.match(r"https?://", a.url):
        ap.error("the address must start with http:// or https://")

    final, status, headers, body, err, hops = follow(a.url, a.timeout)
    if err or not status:
        if "certificate" in err:
            add("FAIL", "Transport", "The certificate is not valid (%s)" % err, "Renew or reinstall the certificate")
        else:
            print("Could not read %s (%s)" % (a.url, err or "no answer"))
            return 2
    else:
        check_transport(a.url, final, headers, hops, a.timeout)
        check_headers(headers)
        check_cookies(headers, final.startswith("https://"))
        check_markup(final, body)
        if a.authorized:
            check_probes(final, a.timeout)
        else:
            add("SKIP", "Exposed files", "Not checked. Run again with --authorized on a site you own or may test")
            add("SKIP", "CORS", "Not checked without --authorized")

    count = {k: sum(1 for r in results if r["level"] == k) for k in ("PASS", "WARN", "FAIL", "INFO", "SKIP")}
    if a.json:
        print(json.dumps({"url": final, "status": status, "counts": count, "results": results}, indent=1))
    else:
        print("Security check: %s (status %s)" % (final, status))
        if len(hops) > 1:
            print("Redirects: " + " -> ".join("%s [%s]" % h for h in hops))
        print()
        for r in results:
            print("%-5s %-14s %s" % (r["level"], r["group"], r["text"]))
        print()
        print("%(PASS)d pass, %(WARN)d warn, %(FAIL)d fail, %(INFO)d info, %(SKIP)d skipped" % count)
        rank = ["Exposed files", "CORS", "Transport", "Cookies", "Errors", "Markup", "Headers", "Disclosure"]
        fails = sorted((r for r in results if r["level"] == "FAIL"), key=lambda r: rank.index(r["group"]))
        if fails:
            print("Fix first:")
            for i, r in enumerate(fails[:5], 1):
                print("  %d. [%s] %s" % (i, r["group"], r["fix"] or r["text"]))
    return 1 if a.strict and count["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
