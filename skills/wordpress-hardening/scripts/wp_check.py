"""Check from outside what a WordPress site gives away. Standard library only.

    python wp_check.py https://example.com/ --authorized

Run it only on a site you own or hold written permission to test. It sends about a dozen
ordinary GET requests. No logins, no password guessing, no payloads.
It never prints user names or file contents, only that they can be read.
"""
import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "wp-check/1.0 (passive check run by the site owner)"
res = []


def add(level, group, text, fix=""):
    res.append({"level": level, "group": group, "text": text, "fix": fix})


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch(url, timeout, limit=300000):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read(limit).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, dict((k.lower(), v) for k, v in e.headers.items()), body
    except Exception:
        return 0, {}, ""


def main():
    ap = argparse.ArgumentParser(description="Check from outside what a WordPress site gives away.")
    ap.add_argument("url", help="home address of the WordPress site")
    ap.add_argument("--authorized", action="store_true", help="you own this site or hold written permission to test it")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not a.authorized:
        print("This check asks for files and addresses a normal visitor would not. Run it only on a site you own\n"
              "or hold written permission to test, and say so with --authorized.")
        return 2
    status, headers, home = fetch(a.url, a.timeout)
    hops = 0
    while status in (301, 302, 307, 308) and headers.get("location") and hops < 5:
        a.url = urllib.parse.urljoin(a.url, headers["location"])
        status, headers, home = fetch(a.url, a.timeout)
        hops += 1
    if not status:
        print("Could not read %s" % a.url)
        return 2
    base = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(a.url))
    if "wp-content" not in home and "wp-includes" not in home and "wp-json" not in headers.get("link", ""):
        add("INFO", "Platform", "The home page does not look like WordPress. The checks below still ran")

    gen = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']WordPress ([\d.]+)", home, re.I)
    if gen:
        add("WARN", "Version", "The home page names the WordPress version (%s)" % gen.group(1), "Remove the generator tag and keep core updated")
    else:
        add("PASS", "Version", "No WordPress version in the home page generator tag")
    s, _, body = fetch(base + "/readme.html", a.timeout)
    if s == 200 and "WordPress" in body:
        add("WARN", "Version", "/readme.html is public and confirms the install", "Delete readme.html or block it")
    plugins = sorted(set(re.findall(r"/wp-content/plugins/([a-z0-9_-]+)/", home)))
    versions = re.findall(r"/wp-content/(?:plugins|themes)/[a-z0-9_-]+/[^\"' ]*\?ver=[\d.]+", home)
    if plugins:
        add("INFO", "Plugins", "%d plugin(s) visible in the page source (%s). Check each for updates" % (len(plugins), ", ".join(plugins[:8])))
    if versions:
        add("WARN", "Plugins", "%d plugin or theme file(s) carry a version number in the address" % len(versions),
            "Update everything. Hiding the number is optional and comes second")

    s, _, body = fetch(base + "/wp-json/wp/v2/users", a.timeout)
    if s == 200 and re.search(r'"slug"\s*:', body):
        add("WARN", "Users", "The REST API lists %d user name(s) to anyone" % len(re.findall(r'"slug"\s*:', body)),
            "Require a login for the users endpoint")
    else:
        add("PASS", "Users", "The REST API does not list users to visitors (status %d)" % s)
    s, h, _ = fetch(base + "/?author=1", a.timeout)
    if s in (301, 302) and "/author/" in h.get("location", ""):
        add("WARN", "Users", "/?author=1 redirects to an author page, which reveals a login name", "Block author scans or redirect them to the home page")
    else:
        add("PASS", "Users", "/?author=1 does not reveal a login name")

    s, _, body = fetch(base + "/xmlrpc.php", a.timeout)
    if s in (200, 405) and "XML-RPC" in body:
        add("WARN", "Login", "xmlrpc.php answers. It lets an attacker try many passwords in one request",
            "Block xmlrpc.php unless Jetpack or the mobile app needs it")
    else:
        add("PASS", "Login", "xmlrpc.php is blocked or absent (status %d)" % s)
    s, _, body = fetch(base + "/wp-login.php", a.timeout)
    if s == 200 and ("loginform" in body or "user_login" in body):
        add("INFO", "Login", "The login page is at the default address. Make sure attempts are limited and admins use two step login")
    elif s:
        add("PASS", "Login", "The default login address does not show a login form (status %d)" % s)

    for path, sign, label in (("/wp-content/debug.log", r"PHP (Warning|Notice|Fatal|Deprecated)", "The debug log"),
                              ("/wp-config.php.bak", r"DB_PASSWORD|DB_NAME", "A backup of wp-config.php"),
                              ("/wp-config.php~", r"DB_PASSWORD|DB_NAME", "An editor copy of wp-config.php"),
                              ("/wp-config.php.save", r"DB_PASSWORD|DB_NAME", "An editor copy of wp-config.php"),
                              ("/wp-config.txt", r"DB_PASSWORD|DB_NAME", "A text copy of wp-config.php"),
                              ("/.git/HEAD", r"^ref: refs/", "The git repository")):
        s, _, body = fetch(base + path, a.timeout, limit=4096)
        if s == 200 and re.search(sign, body):
            add("FAIL", "Exposed files", "%s is public at %s" % (label, path), "Delete or block %s and change every password in it" % path)
    if not any(r["group"] == "Exposed files" for r in res):
        add("PASS", "Exposed files", "No debug log, config copy or git folder is public")
    for path in ("/wp-content/uploads/", "/wp-content/plugins/", "/wp-includes/"):
        s, _, body = fetch(base + path, a.timeout, limit=4096)
        if s == 200 and re.search(r"<title>Index of", body, re.I):
            add("WARN", "Exposed files", "%s shows a file listing" % path, "Switch off directory listing (Options -Indexes or autoindex off)")
    if not a.url.startswith("https://") and urllib.parse.urlsplit(a.url).hostname not in ("127.0.0.1", "localhost"):
        add("FAIL", "Transport", "The site, and so the login, runs over plain HTTP", "Move the site to HTTPS and set FORCE_SSL_ADMIN")
    missing = [n for n in ("x-content-type-options", "content-security-policy", "referrer-policy") if n not in headers]
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
        missing.append("framing protection")
    if missing:
        add("WARN", "Headers", "Missing security headers (%s)" % ", ".join(missing), "Add the headers at the server or with a small plugin")
    else:
        add("PASS", "Headers", "The main security headers are set")

    c = {k: sum(1 for r in res if r["level"] == k) for k in ("PASS", "WARN", "FAIL", "INFO")}
    if a.json:
        print(json.dumps({"url": a.url, "counts": c, "results": res}, indent=1))
        return 0
    print("WordPress check: %s\n" % a.url)
    for r in res:
        print("%-5s %-14s %s" % (r["level"], r["group"], r["text"]))
    print("\n%(PASS)d pass, %(WARN)d warn, %(FAIL)d fail, %(INFO)d info" % c)
    todo = [r for r in res if r["level"] in ("FAIL", "WARN") and r["fix"]]
    todo.sort(key=lambda r: r["level"] != "FAIL")
    if todo:
        print("Fix first:")
        for i, r in enumerate(todo[:5], 1):
            print("  %d. [%s] %s" % (i, r["group"], r["fix"]))
    print("Not seen from outside: user roles, password strength, file permissions, malware, plugin holes. See the skill for those.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
