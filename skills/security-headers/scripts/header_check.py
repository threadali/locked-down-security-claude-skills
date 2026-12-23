"""Judge the security headers of a page and print the lines to add. Standard library only.

    python header_check.py https://example.com/
    python header_check.py --file headers.txt          (saved output of: curl -sI https://example.com/)
    python header_check.py https://example.com/ --server nginx

It sends one ordinary GET request, or none when you pass a saved file.
"""
import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.request

UA = "header-check/1.0 (security header check)"
RECOMMENDED = [
    ("Strict-Transport-Security", "max-age=31536000"),
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
]


def read_url(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            return r.geturl(), r.getheaders()
    except urllib.error.HTTPError as e:
        return url, list(e.headers.items())


def read_file(path):
    pairs = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = re.match(r"^([A-Za-z0-9-]+):\s*(.*)$", line.rstrip("\r\n"))
            if m:
                pairs.append((m.group(1), m.group(2)))
    return path, pairs


def judge(headers, https):
    h = {}
    for k, v in headers:
        h.setdefault(k.lower(), v)
    out = []

    def add(level, name, text, value=""):
        out.append({"level": level, "header": name, "text": text, "add": value})

    v = h.get("strict-transport-security", "")
    m = re.search(r"max-age=(\d+)", v, re.I)
    if not https:
        add("SKIP", "Strict-Transport-Security", "Only counts on HTTPS. This page was read over HTTP or from a file with no scheme")
    elif not v:
        add("FAIL", "Strict-Transport-Security", "Missing. A first visit can be pushed down to plain HTTP", RECOMMENDED[0][1])
    elif not m or int(m.group(1)) < 15552000:
        add("WARN", "Strict-Transport-Security", "max-age is under six months (%s)" % v, RECOMMENDED[0][1])
    else:
        note = " With includeSubDomains, every subdomain must work on HTTPS" if "includesubdomains" in v.lower() else ""
        add("PASS", "Strict-Transport-Security", v + "." + note if note else v)

    v = h.get("content-security-policy", "")
    ro = h.get("content-security-policy-report-only", "")
    if not v and ro:
        add("WARN", "Content-Security-Policy", "Report only mode. It reports but blocks nothing yet")
    elif not v:
        add("FAIL", "Content-Security-Policy", "Missing. An injected script runs with nothing to stop it", RECOMMENDED[1][1])
    else:
        weak = []
        script = re.search(r"(?:^|;)\s*script-src([^;]*)", v, re.I) or re.search(r"(?:^|;)\s*default-src([^;]*)", v, re.I)
        src = script.group(1) if script else ""
        if not script:
            weak.append("no script-src or default-src")
        if "'unsafe-inline'" in src and not re.search(r"'nonce-|'sha(256|384|512)-", src):
            weak.append("'unsafe-inline' for scripts")
        if "'unsafe-eval'" in src:
            weak.append("'unsafe-eval' for scripts")
        if not re.search(r"object-src\s+'none'|default-src\s+'none'", v, re.I):
            weak.append("no object-src 'none'")
        if "base-uri" not in v.lower():
            weak.append("no base-uri")
        add("WARN" if weak else "PASS", "Content-Security-Policy",
            ("Set but weak. " + ", ".join(weak)) if weak else "Set with no obvious gaps")

    v = h.get("x-content-type-options", "")
    if v.lower().strip() == "nosniff":
        add("PASS", "X-Content-Type-Options", "nosniff")
    else:
        add("FAIL", "X-Content-Type-Options", "Missing. A browser may run an upload as a script", "nosniff")

    v = h.get("x-frame-options", "")
    csp = h.get("content-security-policy", "").lower()
    if "frame-ancestors" in csp:
        add("PASS", "Framing", "frame-ancestors is set in the policy" + ("" if v else ". Add X-Frame-Options for old browsers if you still serve them"))
    elif v.upper().strip() in ("DENY", "SAMEORIGIN"):
        add("PASS", "Framing", "X-Frame-Options is %s. Move to frame-ancestors when you add a policy" % v)
    else:
        add("FAIL", "Framing", "Missing. Another site can load this page in a frame and trick a click", "SAMEORIGIN")

    v = h.get("referrer-policy", "")
    if not v:
        add("WARN", "Referrer-Policy", "Missing. The browser default applies", RECOMMENDED[4][1])
    elif v.lower().strip() in ("unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"):
        add("WARN", "Referrer-Policy", "%s can send full addresses to other sites" % v, RECOMMENDED[4][1])
    else:
        add("PASS", "Referrer-Policy", v)

    v = h.get("permissions-policy", "")
    if v:
        add("PASS", "Permissions-Policy", v[:80])
    else:
        add("WARN", "Permissions-Policy", "Missing. Any script on the page may ask for the camera, the microphone or the location", RECOMMENDED[5][1])

    for name in ("cross-origin-opener-policy", "cross-origin-resource-policy"):
        if h.get(name):
            add("PASS", name.title(), h[name])
        else:
            add("INFO", name.title(), "Not set. Worth adding on apps with logins. Test first, it can break popups and embeds")

    if h.get("x-xss-protection", "").strip().startswith("1"):
        add("WARN", "X-XSS-Protection", "This old header can cause holes of its own. Remove it or set it to 0")
    leak = [k + ": " + h[k] for k in ("x-powered-by", "x-aspnet-version", "x-generator") if h.get(k)]
    if re.search(r"\d+\.\d+", h.get("server", "")):
        leak.append("server: " + h["server"])
    if leak:
        add("WARN", "Disclosure", "Names the software and version (%s)" % ", ".join(leak))
    return out


def config(results, server):
    todo = [(n, v) for n, v in RECOMMENDED
            if any(r["add"] and r["level"] in ("FAIL", "WARN") and (r["header"] == n or (r["header"] == "Framing" and n == "X-Frame-Options"))
                   for r in results)]
    if not todo:
        return []
    if server == "nginx":
        return ['add_header %s "%s" always;' % t for t in todo]
    if server == "apache":
        return ['Header always set %s "%s"' % t for t in todo]
    if server == "caddy":
        return ["header {"] + ['    %s "%s"' % t for t in todo] + ["}"]
    return ["%s: %s" % t for t in todo]


def main():
    ap = argparse.ArgumentParser(description="Judge the security headers of a page and print the lines to add.")
    ap.add_argument("url", nargs="?", help="address of the page")
    ap.add_argument("--file", help="saved response headers, for example from curl -sI")
    ap.add_argument("--https", action="store_true", help="with --file, say the headers came from an HTTPS page")
    ap.add_argument("--server", choices=["nginx", "apache", "caddy", "plain"], default="plain", help="print the missing headers in this config format")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not a.url and not a.file:
        ap.error("give an address or --file")
    try:
        source, headers = read_file(a.file) if a.file else read_url(a.url, a.timeout)
    except Exception as e:
        print("Could not read the headers (%s)" % getattr(e, "reason", e))
        return 2
    https = a.https if a.file else source.startswith("https://")
    results = judge(headers, https)
    lines = config(results, a.server)
    if a.json:
        print(json.dumps({"source": source, "results": results, "add": lines}, indent=1))
        return 0
    print("Security headers: %s\n" % source)
    for r in results:
        print("%-5s %-28s %s" % (r["level"], r["header"], r["text"]))
    c = {k: sum(1 for r in results if r["level"] == k) for k in ("PASS", "WARN", "FAIL")}
    print("\n%(PASS)d pass, %(WARN)d warn, %(FAIL)d fail" % c)
    if lines:
        print("\nLines to add (%s). The policy line is a strict starting point, test it in report only mode first:" % a.server)
        for line in lines:
            print("  " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
