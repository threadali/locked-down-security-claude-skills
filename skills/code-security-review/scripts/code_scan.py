"""List the lines in a codebase that deserve a security reviewer's eyes first. Standard library only.

    python code_scan.py .
    python code_scan.py src --json

These are leads, not findings. A match means "read this line", a clean run does not mean the code is safe.
It reads files on your disk and sends nothing anywhere.
"""
import argparse
import json
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".nuxt",
             "target", "coverage", "bower_components", "migrations", "wp-includes", "wp-admin"}
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
PY = (".py",)
PHP = (".php", ".phtml")
ANY = JS + PY + PHP + (".rb", ".go", ".java", ".cs")
# id, level, group, file types, pattern, what to check
RULES = [
    ("sql-string", "HIGH", "Injection", ANY,
     r"(?i)(execute|query|raw|prepare|cursor\.\w+)\s*\(\s*(f[\"']|[\"'][^\"']*(select|insert|update|delete)\b[^\"']*[\"']\s*(\+|%|\.\s*\$|\.format)|`[^`]*(select|insert|update|delete)\b[^`]*\$\{)",
     "SQL built from text. Check that no user input reaches it and switch to bound parameters"),
    ("sql-php", "HIGH", "Injection", PHP,
     r"(?i)(mysqli?_query|->query|->get_results|->get_var|->get_row)\s*\([^;]*(select|insert|update|delete)[^;]*\$(?!wpdb->prepare)",
     "Query with a PHP variable inside. Use a prepared statement"),
    ("shell", "HIGH", "Injection", PY, r"(shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\()", "Shell command. Pass a list of arguments and no shell"),
    ("shell-js", "HIGH", "Injection", JS, r"(child_process|\bexecSync|\bexec)\s*\(\s*(`[^`]*\$\{|[^)]*\+)", "Shell command built from text. Use execFile with an argument list"),
    ("shell-php", "HIGH", "Injection", PHP, r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$", "Shell command with a variable. Escape each argument or avoid the shell"),
    ("eval", "HIGH", "Injection", JS + PY + PHP, r"(?<![\w.])(eval|exec)\s*\((?!\s*[\"'][^\"']*[\"']\s*\))|new Function\s*\(", "Runs text as code. Remove it or prove no outside input reaches it"),
    ("deserialize", "HIGH", "Unsafe data", PY, r"(pickle\.loads?|yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)|marshal\.loads)\s*\(?", "Loading this format can run code. Use JSON or a safe loader"),
    ("deserialize-php", "HIGH", "Unsafe data", PHP, r"\bunserialize\s*\(\s*\$", "unserialize on a variable can run code. Use JSON"),
    ("include-php", "HIGH", "Injection", PHP, r"\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)", "File include from request data"),
    ("xss-html", "MEDIUM", "Cross site scripting", JS, r"(\.innerHTML\s*=(?!\s*[\"'`]\s*[\"'`])|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(|dangerouslySetInnerHTML|v-html\s*=|\{@html)", "Writes HTML from a value. Use text, or sanitize with a trusted library"),
    ("xss-php", "HIGH", "Cross site scripting", PHP, r"\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)", "Request data printed without escaping"),
    ("xss-template", "MEDIUM", "Cross site scripting", (".html", ".jinja", ".j2", ".twig", ".ejs", ".erb", ".blade.php"),
     r"(\|\s*safe\b|\{%\s*autoescape\s+(off|false)|<%-|\{!!|\|\s*raw\b)", "Escaping is switched off here. Confirm the value can never hold user input"),
    ("tls-off", "HIGH", "Transport", ANY, r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED)", "Certificate checking is switched off"),
    ("weak-hash", "MEDIUM", "Cryptography", ANY, r"(?i)\b(md5|sha1)\s*\([^)]*(pass|pwd|secret|token)", "Fast hash on a password or token. Use argon2id or bcrypt for passwords"),
    ("weak-random", "MEDIUM", "Cryptography", JS + PY + PHP, r"(?i)(token|secret|password|otp|nonce|session)\w*\s*=[^;\n]*(Math\.random\(|\brandom\.(random|randint|choice)\(|\b(rand|mt_rand|uniqid)\()", "Guessable random source for a secret. Use the crypto random of the language"),
    ("jwt-none", "HIGH", "Authentication", ANY, r"(?i)(algorithms?\s*[:=]\s*\[?\s*[\"']none[\"']|jwt\.decode\s*\([^)]*verify\s*=\s*False|jwt\.decode\s*\([^)]*verify_signature[\"']?\s*:\s*False|ignoreExpiration\s*:\s*true)", "Token checked without its signature or expiry"),
    ("debug-on", "MEDIUM", "Configuration", ANY, r"(^\s*DEBUG\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True|define\(\s*['\"]WP_DEBUG_DISPLAY['\"]\s*,\s*true|display_errors['\"]?\s*,\s*['\"]?(1|on))", "Debug output on. Fine locally, a leak in production"),
    ("cors-any", "MEDIUM", "Configuration", ANY, r"(?i)(Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*|origin\s*:\s*(true|['\"]\*)|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|allow_origins\s*=\s*\[\s*['\"]\*)", "Any origin allowed. Fine for public data, a hole with cookies"),
    ("csrf-off", "MEDIUM", "Configuration", ANY, r"(@csrf_exempt|csrf\s*:\s*false|VerifyCsrfToken.*except|protect_from_forgery\s+with:\s*:null_session|WTF_CSRF_ENABLED\s*=\s*False)", "Protection against forged requests is off here"),
    ("path-join", "MEDIUM", "File access", JS + PY + PHP, r"(open|readFile(Sync)?|sendFile|send_file|file_get_contents|fopen|unlink|readfile)\s*\([^)]*(req\.(query|params|body)|request\.(args|GET|form|query_params)|\$_(GET|POST|REQUEST))", "File path from request data. Check for ../ and keep it inside one folder"),
    ("ssrf", "MEDIUM", "Server side request", JS + PY + PHP, r"(requests\.(get|post)|urlopen|fetch|axios(\.get|\.post)?|curl_init|file_get_contents)\s*\([^)]*(req\.(query|params|body)|request\.(args|GET|form|json|query_params)|\$_(GET|POST|REQUEST))", "Server fetches an address from the request. Allow list the hosts"),
    ("upload", "MEDIUM", "File upload", PHP + PY + JS, r"(move_uploaded_file\s*\(|\.save\s*\(\s*[^)]*filename|multer\s*\(\s*\{?\s*dest)", "File upload. Check the type by content, rename the file and store it outside the web root"),
    ("wp-nonce", "MEDIUM", "WordPress", PHP, r"add_action\s*\(\s*['\"]wp_ajax_(nopriv_)?", "AJAX action. Its handler needs check_ajax_referer and current_user_can"),
    ("wp-rest-open", "MEDIUM", "WordPress", PHP, r"['\"]permission_callback['\"]\s*=>\s*['\"]__return_true['\"]", "REST route open to everyone. Confirm that is meant"),
    ("mass-assign", "MEDIUM", "Access control", JS + PY + PHP, r"(\.create\s*\(\s*req\.body\s*\)|\.update\s*\(\s*req\.body\s*\)|\*\*request\.(json|data|POST)|fields\s*=\s*['\"]__all__['\"]|\$request->all\(\))", "Whole request saved to the model. A user can set fields such as role or price"),
]
RULES = [(i, l, g, t, re.compile(p), w) for i, l, g, t, p, w in RULES]
ORDER = {"HIGH": 0, "MEDIUM": 1}


def main():
    ap = argparse.ArgumentParser(description="List the lines in a codebase that deserve a security reviewer's eyes first.")
    ap.add_argument("path", help="folder or file to scan")
    ap.add_argument("--max-per-rule", type=int, default=8, help="lines shown per rule (default 8)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    paths = []
    if os.path.isfile(a.path):
        paths = [a.path]
    else:
        for folder, dirs, files in os.walk(a.path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            paths += [os.path.join(folder, f) for f in files]
    if not paths:
        print("Nothing to scan at %s" % a.path)
        return 2
    hits, scanned = [], 0
    root = a.path if os.path.isdir(a.path) else os.path.dirname(a.path) or "."
    for path in paths:
        low = path.lower()
        rules = [r for r in RULES if low.endswith(r[3])]
        if not rules or low.endswith((".min.js", ".bundle.js")):
            continue
        try:
            if os.path.getsize(path) > 800000:
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        scanned += 1
        rel = os.path.relpath(path, root).replace("\\", "/")
        for n, line in enumerate(lines, 1):
            if len(line) > 600 or re.match(r"\s*(#|//|\*|/\*)", line):
                continue
            for rid, level, group, _, rx, what in rules:
                if rx.search(line):
                    hits.append({"rule": rid, "level": level, "group": group, "file": rel, "line": n,
                                 "code": line.strip()[:110], "check": what})
    hits.sort(key=lambda h: (ORDER[h["level"]], h["group"], h["rule"], h["file"], h["line"]))
    if a.json:
        print(json.dumps({"scanned_files": scanned, "leads": hits}, indent=1))
        return 0
    print("Code scan: %s (%d source files read)\n" % (a.path, scanned))
    last, shown = None, 0
    for h in hits:
        if h["rule"] != last:
            last, shown = h["rule"], 0
            total = sum(1 for x in hits if x["rule"] == h["rule"])
            print("%-6s %s (%d). %s" % (h["level"], h["group"], total, h["check"]))
        shown += 1
        if shown <= a.max_per_rule:
            print("         %s:%d  %s" % (h["file"], h["line"], h["code"]))
        elif shown == a.max_per_rule + 1:
            print("         ... more, use --json for all")
    high = sum(1 for h in hits if h["level"] == "HIGH")
    print("\n%d lead(s), %d high. Leads are lines to read, not proven holes. No lead for a file does not mean it is safe." % (len(hits), high))
    return 0


if __name__ == "__main__":
    sys.exit(main())
