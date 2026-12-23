"""Write a small made up project full of the mistakes the scan scripts look for.

    python docs/examples/make_leaky_app.py tmp/leaky-app

Every key in it is fake and is put together here from pieces, so no real looking secret sits in this repository.
"""
import os
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "tmp/leaky-app"
if out in ("-h", "--help"):
    print("usage: make_leaky_app.py [folder]")
    sys.exit(0)
fake = lambda head, n: head + ("0A1b2C3d4E5f6G7h8I9j" * 5)[:n]
FILES = {
    "config.py": '\n'.join([
        'DEBUG = True',
        'DATABASE_URL = "postgres://shop:' + 'Tr0ub4dor' + '&3xample@db.internal:5432/shop"',
        'STRIPE_SECRET_KEY = "' + fake("sk_" + "live_", 24) + '"',
        'AWS_ACCESS_KEY_ID = "' + "AKIA" + "QX7EXAMPLE2KLMN4" + '"',
        'SESSION_SECRET = "changeme"', '']),
    ".env": 'APP_ENV=production\nMAIL_PASSWORD=' + 'Winter' + '2026!mail\nAPI_TOKEN=' + fake("", 30) + '\n',
    ".env.example": "APP_ENV=local\nMAIL_PASSWORD=\nAPI_TOKEN=\n",
    "app.py": '\n'.join([
        'import hashlib, pickle, random, subprocess, requests',
        'from flask import Flask, request, send_file',
        'app = Flask(__name__)',
        '',
        '@app.route("/orders")',
        'def orders():',
        '    cur = db.cursor()',
        '    cur.execute("SELECT * FROM orders WHERE customer = \'%s\'" % request.args["customer"])',
        '    return {"orders": cur.fetchall()}',
        '',
        '@app.route("/invoice")',
        'def invoice():',
        '    return send_file("/srv/invoices/" + request.args["file"])',
        '',
        '@app.route("/preview")',
        'def preview():',
        '    return requests.get(request.args["url"], verify=False).text',
        '',
        '@app.route("/thumb")',
        'def thumb():',
        '    subprocess.run("convert " + request.args["name"] + " out.png", shell=True)',
        '    return "ok"',
        '',
        'def reset_token():',
        '    token = str(random.randint(100000, 999999))',
        '    return token',
        '',
        'def store_password(password):',
        '    return hashlib.md5(password.encode()).hexdigest()',
        '',
        'def load_cart(blob):',
        '    return pickle.loads(blob)',
        '',
        'app.run(debug=True)', '']),
    "static/cart.js": '\n'.join([
        'const q = new URLSearchParams(location.search).get("q");',
        'document.getElementById("result").innerHTML = "Results for " + q;',
        'fetch("/api/cart", { headers: { Authorization: "Bearer " + localStorage.getItem("token") } });', '']),
    "plugin/shop-export.php": '\n'.join([
        '<?php',
        'add_action( "wp_ajax_nopriv_shop_export", "shop_export" );',
        'function shop_export() {',
        '    global $wpdb;',
        '    $rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}orders WHERE status = \'" . $_GET["status"] . "\'" );',
        '    echo "Exported " . $_GET["status"];',
        '    wp_die();',
        '}', '']),
    ".gitignore": "node_modules/\n",
}
for name, text in FILES.items():
    path = os.path.join(out, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
print("wrote %d files to %s" % (len(FILES), out))
