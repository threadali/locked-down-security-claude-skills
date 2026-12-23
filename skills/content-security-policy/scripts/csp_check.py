"""Read a Content-Security-Policy and list what an attacker could still do. Standard library only.

    python csp_check.py "default-src 'self'; script-src 'self' 'unsafe-inline'"
    python csp_check.py --url https://example.com/

With --url it sends one ordinary GET request and reads the policy from the response header.
"""
import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.request

# Hosts that serve other people's files, so allowing the whole host allows any script on it.
OPEN_HOSTS = ("cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "ajax.googleapis.com", "raw.githubusercontent.com",
              "*.googleapis.com", "*.cloudfront.net", "*.amazonaws.com", "*.herokuapp.com", "*.github.io")


def parse(policy):
    out = {}
    for part in policy.split(";"):
        bits = part.split()
        if bits:
            out.setdefault(bits[0].lower(), bits[1:])
    return out


def judge(policy, report_only=False):
    d = parse(policy)
    res = []

    def add(level, directive, text, fix=""):
        res.append({"level": level, "directive": directive, "text": text, "fix": fix})

    if report_only:
        add("WARN", "mode", "Report only. Nothing is blocked until the header is renamed to Content-Security-Policy")
    default = d.get("default-src")
    script = d.get("script-src", default)
    name = "script-src" if "script-src" in d else "default-src"
    if default is None:
        add("WARN", "default-src", "Missing, so every type of file without its own rule is allowed from anywhere", "Add default-src 'self'")
    if script is None:
        add("FAIL", "script-src", "No script rule and no default-src, so any script runs", "Add script-src with a nonce or 'self'")
    else:
        has_nonce = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
        strict = "'strict-dynamic'" in script
        if "'unsafe-inline'" in script and not has_nonce:
            add("FAIL", name, "'unsafe-inline' lets an injected script tag or an onclick attribute run, which is the attack the policy is for",
                "Move inline scripts to files or give each a nonce, then remove 'unsafe-inline'")
        elif "'unsafe-inline'" in script:
            add("INFO", name, "'unsafe-inline' is ignored by current browsers because a nonce or hash is present. It only helps very old ones")
        if "'unsafe-eval'" in script:
            add("WARN", name, "'unsafe-eval' lets text be run as code. A nonce does not switch this off", "Remove eval and string timers, then remove 'unsafe-eval'")
        if strict and not has_nonce:
            add("FAIL", name, "'strict-dynamic' without a nonce or hash trusts nothing, so no script runs", "Add a per response nonce")
        if not strict:
            for s in script:
                if s in ("*", "https:", "http:"):
                    add("FAIL", name, "%s allows scripts from any site" % s, "List the exact hosts or use a nonce with 'strict-dynamic'")
                elif s == "data:":
                    add("FAIL", name, "data: lets a script be written straight into an address", "Remove data: from the script rule")
                elif s.startswith("http://"):
                    add("WARN", name, "%s is loaded without encryption" % s, "Use https")
                elif any(s.replace("https://", "").rstrip("/") == h for h in OPEN_HOSTS):
                    add("WARN", name, "%s hosts files from anyone, so allowing the whole host allows any script on it" % s,
                        "Allow the exact path of your file, or use a nonce or a hash")
        if not has_nonce and not strict and not any(x["level"] == "FAIL" for x in res):
            add("INFO", name, "A host list works but is easy to get wrong. A nonce with 'strict-dynamic' is stronger and shorter")
    obj = d.get("object-src", default)
    if obj != ["'none'"]:
        add("WARN", "object-src", "Plugins are not switched off", "Add object-src 'none'")
    if "base-uri" not in d:
        add("WARN", "base-uri", "Missing. An injected base tag can point every relative script at another site", "Add base-uri 'self' (or 'none')")
    if "frame-ancestors" not in d:
        add("WARN", "frame-ancestors", "Missing, so the policy does not stop other sites from framing the page", "Add frame-ancestors 'self' (or 'none')")
    if "form-action" not in d:
        add("INFO", "form-action", "Missing. An injected form can post to another site. default-src does not cover this", "Add form-action 'self'")
    style = d.get("style-src", default) or []
    if "'unsafe-inline'" in style:
        add("INFO", "style-src", "'unsafe-inline' for styles is a small risk and often needed. Leave it until scripts are locked down")
    if "report-uri" not in d and "report-to" not in d:
        add("INFO", "reporting", "No report address, so you will not hear when the policy blocks something real")
    if "upgrade-insecure-requests" not in d and "block-all-mixed-content" not in d:
        add("INFO", "upgrade-insecure-requests", "Not set. Add it if old pages still link files over http")
    if not any(x["level"] in ("FAIL", "WARN") for x in res):
        add("PASS", "policy", "No gap found by these checks")
    return res


def main():
    ap = argparse.ArgumentParser(description="Read a Content-Security-Policy and list what an attacker could still do.")
    ap.add_argument("policy", nargs="?", help="the policy text, in quotes")
    ap.add_argument("--url", help="read the policy from this page's response header")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    report_only = False
    policy = a.policy
    if a.url:
        req = urllib.request.Request(a.url, headers={"User-Agent": "csp-check/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=a.timeout, context=ssl.create_default_context()) as r:
                headers = r.headers
        except urllib.error.HTTPError as e:
            headers = e.headers
        except Exception as e:
            print("Could not read %s (%s)" % (a.url, getattr(e, "reason", e)))
            return 2
        policy = headers.get("Content-Security-Policy")
        if not policy:
            policy = headers.get("Content-Security-Policy-Report-Only")
            report_only = bool(policy)
        if not policy:
            print("FAIL  %s sends no Content-Security-Policy header" % a.url)
            return 0
    if not policy:
        ap.error("give a policy in quotes or --url")
    res = judge(policy, report_only)
    if a.json:
        print(json.dumps({"policy": policy, "results": res}, indent=1))
        return 0
    print("Policy: %s\n" % policy)
    for r in res:
        print("%-5s %-26s %s" % (r["level"], r["directive"], r["text"]))
        if r["fix"]:
            print("      -> %s" % r["fix"])
    c = {k: sum(1 for r in res if r["level"] == k) for k in ("FAIL", "WARN", "INFO")}
    print("\n%(FAIL)d fail, %(WARN)d warn, %(INFO)d info" % c)
    return 0


if __name__ == "__main__":
    sys.exit(main())
