"""A small local site with the security mistakes we meet most often, and the same site fixed.

    python docs/examples/demo_server.py --mode leaky
    python docs/examples/demo_server.py --mode fixed
    python docs/examples/demo_server.py --mode wordpress
    python docs/examples/demo_server.py --mode wordpress-fixed

It listens on 127.0.0.1 only. Every file it serves is made up in this script, nothing is read from disk.
Stop it with Ctrl+C.
"""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Corner Coffee</title>
%s
<script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"%s></script>
</head><body><h1>Corner Coffee</h1><p>Fresh beans, roasted on Mondays.</p>
<form method="post" action="/login"><input name="email"><input name="password" type="password"><button>Log in</button></form>
</body></html>"""

SRI = ' integrity="sha384-1H217gwSVyLSIfaLxHbE7dRb3v4mYCKbpQvzx0cegeju1MVsGrX5xXxAvs/HgeFs" crossorigin="anonymous"'
WP_HEAD = ('<meta name="generator" content="WordPress 6.1.1">\n'
           '<link rel="stylesheet" href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.6.4">\n'
           '<link rel="stylesheet" href="/wp-content/plugins/elementor/assets/css/frontend.min.css?ver=3.9.0">\n'
           '<link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=3.9.4">')
WP_HEAD_FIXED = ('<link rel="stylesheet" href="/wp-content/plugins/contact-form-7/includes/css/styles.css">\n'
                 '<link rel="stylesheet" href="/wp-content/themes/astra/style.css">')

LEAKY_FILES = {
    "/.git/HEAD": "ref: refs/heads/main\n",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://git.example/shop.git\n",
    "/.env": "APP_ENV=production\nDB_HOST=127.0.0.1\nDB_PASSWORD=this-is-a-made-up-value\n",
    "/backup.sql": "-- MySQL dump 10.13\nCREATE TABLE users (id INT, email VARCHAR(190));\n",
    "/phpinfo.php": "<html><title>phpinfo()</title><h1>PHP Version 7.4.3</h1></html>",
    "/package-lock.json": "{\"name\": \"shop\", \"lockfileVersion\": 3}",
}
WP_LEAKY = {
    "/readme.html": "<html><h1>WordPress</h1><p>Version 6.1.1</p></html>",
    "/wp-content/debug.log": "[01-Dec-2026 10:00:00 UTC] PHP Warning:  Undefined variable $x in /var/www/html/wp-content/plugins/x/x.php on line 3\n",
    "/wp-config.php.bak": "<?php\ndefine( 'DB_NAME', 'shop' );\ndefine( 'DB_PASSWORD', 'this-is-a-made-up-value' );\n",
    "/wp-content/uploads/": "<html><title>Index of /wp-content/uploads</title><h1>Index of /wp-content/uploads</h1></html>",
    "/wp-json/wp/v2/users": "[{\"id\":1,\"name\":\"admin\",\"slug\":\"admin\"},{\"id\":2,\"name\":\"Sam\",\"slug\":\"sam\"}]",
    "/wp-admin/install.php": "<html><h1>Already Installed</h1></html>",
}
TRACE = ("Traceback (most recent call last):\n  File \"/var/www/shop/app.py\", line 41, in view\n"
         "    row = db.execute(query)\nKeyError: 'page'\n")
GOOD_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net/npm/jquery@3.7.1/; "
                                "object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
]


class Site(BaseHTTPRequestHandler):
    mode = "leaky"

    def version_string(self):
        return "nginx" if "fixed" in self.mode else "Apache/2.4.41 (Ubuntu)"

    def log_message(self, *a):
        pass

    def reply(self, status, body, ctype="text/html; charset=utf-8", extra=()):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if "fixed" in self.mode:
            for k, v in GOOD_HEADERS:
                self.send_header(k, v)
        else:
            self.send_header("X-Powered-By", "PHP/7.4.3")
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        fixed = "fixed" in self.mode
        wp = self.mode.startswith("wordpress")
        path = self.path.split("?")[0]
        if path == "/":
            if "author=" in self.path and wp and not fixed:
                return self.reply(301, "", extra=[("Location", "/author/admin/")])
            head = (WP_HEAD_FIXED if fixed else WP_HEAD) if wp else ""
            cookie = "session_id=abc123; Path=/" + ("; HttpOnly; SameSite=Lax" if fixed else "")
            return self.reply(200, PAGE % (head, SRI if fixed else ""), extra=[("Set-Cookie", cookie)])
        if path == "/.well-known/security.txt" and fixed:
            return self.reply(200, "Contact: mailto:security@example.com\nExpires: 2027-06-30T00:00:00.000Z\n", "text/plain")
        if wp and path == "/wp-login.php":
            return self.reply(200, "<html><form id=\"loginform\"><input name=\"log\"><input name=\"pwd\"></form></html>")
        if wp and path == "/xmlrpc.php":
            if fixed:
                return self.reply(403, "Forbidden")
            return self.reply(405, "XML-RPC server accepts POST requests only.", "text/plain")
        if wp and path == "/wp-json/wp/v2/users" and fixed:
            return self.reply(401, "{\"code\":\"rest_forbidden\"}", "application/json")
        if not fixed:
            files = dict(LEAKY_FILES, **(WP_LEAKY if wp else {}))
            if path in files:
                return self.reply(200, files[path], "text/plain")
            return self.reply(500, "<pre>" + TRACE + "</pre>")
        return self.reply(404, "<h1>Page not found</h1>")

    do_HEAD = do_GET


def main():
    ap = argparse.ArgumentParser(description="Local demo site for the security check scripts.")
    ap.add_argument("--mode", choices=["leaky", "fixed", "wordpress", "wordpress-fixed"], default="leaky")
    ap.add_argument("--port", type=int, default=8791)
    a = ap.parse_args()
    Site.mode = a.mode
    print("Demo site (%s) on http://127.0.0.1:%d/" % (a.mode, a.port), flush=True)
    try:
        ThreadingHTTPServer(("127.0.0.1", a.port), Site).serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
