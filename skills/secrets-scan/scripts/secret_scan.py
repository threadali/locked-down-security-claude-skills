"""Find passwords, API keys and private keys left in a project folder. Standard library only.

    python secret_scan.py .
    python secret_scan.py path/to/project --history
    python secret_scan.py . --json

It reads files on your disk and, with --history, the output of git log. It sends nothing anywhere.
A found value is never printed in full. You see the first four characters and the length.
"""
import argparse
import json
import math
import os
import re
import subprocess
import sys

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".nuxt",
             "target", ".idea", ".vscode", "coverage", ".tox", ".mypy_cache", "bower_components"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tar", ".7z",
            ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".mov", ".exe", ".dll", ".so", ".pyc", ".lock", ".map", ".min.js"}
# name, level, pattern. The value to mask is group 1 when there is one.
RULES = [
    ("Private key", "FAIL", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"),
    ("AWS access key id", "FAIL", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ("AWS secret access key", "FAIL", r"(?i)aws.{0,20}secret.{0,20}['\"=:\s]([A-Za-z0-9/+]{40})\b"),
    ("GitHub token", "FAIL", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    ("Stripe live key", "FAIL", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})"),
    ("Stripe test key", "WARN", r"\b(sk_test_[A-Za-z0-9]{20,})"),
    ("Slack token", "FAIL", r"\b(xox[abprs]-[A-Za-z0-9-]{20,})"),
    ("Slack webhook", "FAIL", r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]{30,})"),
    ("Google API key", "FAIL", r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    ("OpenAI or Anthropic key", "FAIL", r"\b(sk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,})"),
    ("SendGrid key", "FAIL", r"\b(SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,})"),
    ("Twilio key", "FAIL", r"\b(SK[0-9a-f]{32})\b"),
    ("npm token", "FAIL", r"\b(npm_[A-Za-z0-9]{36})\b"),
    ("JSON web token", "WARN", r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
    ("Password in a connection address", "FAIL", r"\b[a-z][a-z0-9+]{2,}://[^\s:/@'\"]+:([^\s@'\"{}$<]{4,})@[^\s'\"]+"),
    ("Password or secret in code", "WARN",
     r"(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|private[_-]?key)[\w.-]*"
     r"['\"]?\s*(?:=>|[:=])\s*['\"]([^'\"\s]{8,})['\"]"),
    ("WordPress database password", "FAIL", r"define\(\s*['\"]DB_PASSWORD['\"]\s*,\s*['\"]([^'\"]{4,})['\"]"),
]
RULES = [(n, l, re.compile(p)) for n, l, p in RULES]
PLACEHOLDER = re.compile(r"(?i)^(x{4,}|\*{4,}|\.{3,}|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|change[-_ ]?me.*|your[-_ ].*|example.*|"
                         r"placeholder.*|dummy.*|test(ing)?|password|secret|none|null|true|false|todo.*|redacted.*|process\.env.*|os\.environ.*)$")
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*['\"]?([^'\"\s#]{6,})")


def entropy(s):
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def mask(value):
    return "%s... (%d characters)" % (value[:4], len(value))


def scan_line(line, is_env):
    found = []
    for name, level, rx in RULES:
        m = rx.search(line)
        if not m:
            continue
        value = m.group(1) if rx.groups else ""
        if value and PLACEHOLDER.match(value):
            continue
        if name == "Password or secret in code" and (entropy(value) < 2.5 or re.search(r"[(){}\[\]]|^https?:", value)):
            continue
        found.append((name, level, mask(value) if value else "key block"))
        break
    if not found and is_env:
        m = ENV_LINE.match(line)
        if m and not PLACEHOLDER.match(m.group(2)):
            found.append(("Secret in an env file (%s)" % m.group(1), "WARN", mask(m.group(2))))
    return found


def walk(root):
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            low = f.lower()
            if any(low.endswith(e) for e in SKIP_EXT):
                continue
            yield os.path.join(folder, f)


def git(root, *args):
    try:
        r = subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, encoding="utf-8", errors="replace")
        return r.stdout if r.returncode == 0 else None
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser(description="Find passwords, API keys and private keys left in a project folder.")
    ap.add_argument("path", help="project folder to scan")
    ap.add_argument("--history", action="store_true", help="also scan every line ever added in the git history")
    ap.add_argument("--max-size", type=int, default=1000000, help="skip files larger than this many bytes (default 1000000)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="exit with code 1 when anything is found")
    a = ap.parse_args()
    root = a.path
    if not os.path.isdir(root):
        print("Not a folder: %s" % root)
        return 2
    hits, scanned = [], 0
    for path in walk(root):
        try:
            if os.path.getsize(path) > a.max_size:
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        if b"\x00" in raw[:2048]:
            continue
        scanned += 1
        rel = os.path.relpath(path, root).replace("\\", "/")
        base = os.path.basename(rel).lower()
        is_env = base.startswith(".env") or base.endswith(".env")
        if is_env and re.search(r"example|sample|template|dist", base):
            continue
        for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
            if len(line) > 2000:
                continue
            for name, level, shown in scan_line(line, is_env):
                hits.append({"level": level, "file": rel, "line": n, "kind": name, "value": shown, "where": "file"})

    notes = []
    tracked = git(root, "ls-files")
    if tracked is None:
        notes.append("INFO  Not a git repository, so tracked files and history were not checked")
    else:
        files = tracked.splitlines()
        env = [f for f in files if re.search(r"(^|/)\.env(\.|$)", f) and not re.search(r"example|sample|template|dist", f)]
        keys = [f for f in files if re.search(r"\.(pem|key|p12|pfx|jks|keystore)$|(^|/)id_(rsa|ed25519|ecdsa)$", f)]
        for f in env:
            notes.append("FAIL  %s is tracked by git. Everything in it counts as leaked to anyone with the repository" % f)
        for f in keys:
            notes.append("WARN  %s is tracked by git and looks like a key or certificate store" % f)
        ignore = ""
        try:
            with open(os.path.join(root, ".gitignore"), encoding="utf-8", errors="replace") as fh:
                ignore = fh.read()
        except OSError:
            pass
        if not re.search(r"(?m)^\s*\*?\.env", ignore):
            notes.append("WARN  .gitignore has no rule for .env files")
        if a.history:
            log = git(root, "log", "--all", "-p", "--no-color", "--unified=0", "--format=commit %h %ad", "--date=short")
            commit, fname, seen = "", "", {(h["file"], h["kind"], h["value"]) for h in hits}
            for line in (log or "").splitlines():
                if line.startswith("commit "):
                    commit = line[7:]
                elif line.startswith("+++ b/"):
                    fname = line[6:]
                elif line.startswith("+") and not line.startswith("+++") and len(line) < 2000:
                    base = os.path.basename(fname).lower()
                    for name, level, shown in scan_line(line[1:], base.startswith(".env")):
                        key = (fname, name, shown)
                        if key not in seen:
                            seen.add(key)
                            hits.append({"level": level, "file": fname, "line": 0, "kind": name, "value": shown, "where": "history " + commit})

    if a.json:
        print(json.dumps({"scanned_files": scanned, "hits": hits, "notes": notes}, indent=1))
    else:
        print("Secret scan: %s (%d files read)\n" % (root, scanned))
        for h in hits:
            place = "%s:%d" % (h["file"], h["line"]) if h["where"] == "file" else "%s (%s)" % (h["file"], h["where"])
            print("%-5s %-40s %-26s %s" % (h["level"], h["kind"][:40], h["value"], place))
        for n in notes:
            print(n)
        fails = sum(1 for h in hits if h["level"] == "FAIL")
        print("\n%d likely secret(s), %d to look at, %d note(s)" % (fails, len(hits) - fails, len(notes)))
        if hits:
            print("A secret that reached a shared repository is leaked. Rotate it first, then remove it from the code.")
    return 1 if a.strict and hits else 0


if __name__ == "__main__":
    sys.exit(main())
