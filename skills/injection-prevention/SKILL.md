---
name: injection-prevention
description: Finds and fixes injection holes where user input is run as a command. Covers SQL injection, NoSQL injection, OS command injection, path traversal, server side request forgery (SSRF), template injection and unsafe deserialization, each with the unsafe pattern, the safe replacement and a test. Use when asked to fix or check for SQL injection, command injection, path traversal, SSRF or template injection, when a scanner or review reports one, when writing code that builds queries, shell commands, file paths or outgoing requests from user input.
metadata:
  version: 1.0.0
---

# Injection prevention

Every injection is the same mistake. Data and commands were joined into one string, and an interpreter could not tell them apart. The fix is the same too. Keep them apart with an API that takes the data as data.

**Source.** The patterns the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) searches for in every code review, with the replacement we use for each.

## Before you start (restate in three lines)
1. The language, framework and database.
2. Whether this is one reported hole or a sweep of the codebase.
3. Whether a test setup exists to prove a fix in.

## Find the sinks
Search for the places where a string becomes a command. The script in `code-security-review` lists them. By hand, search for query calls with string building, `exec`, `system`, `shell=True`, `eval`, file opens with request values, HTTP calls with request values, template rendering from strings, and `pickle`, `unserialize` or `yaml.load`. Then follow each back to see whether outside input can reach it. Input is not only form fields. Headers, cookies, file names, values read back from the database, and data from other services all count.

## SQL injection
```python
# hole
cur.execute("SELECT * FROM users WHERE email = '%s'" % email)
# fixed
cur.execute("SELECT * FROM users WHERE email = %s", (email,))
```
```js
// hole
db.query(`SELECT * FROM users WHERE email = '${email}'`);
// fixed
db.query("SELECT * FROM users WHERE email = $1", [email]);
```
```php
// hole
$wpdb->get_results( "SELECT * FROM {$wpdb->prefix}orders WHERE status = '$status'" );
// fixed
$wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}orders WHERE status = %s", $status ) );
```
Bound parameters cover values only. Table names, column names and sort directions cannot be bound. Map them from an allow list.
```python
ORDER = {"newest": "created_at DESC", "price": "price ASC"}
sql = "SELECT * FROM products ORDER BY " + ORDER.get(request.args.get("sort"), "created_at DESC")
```
An ORM is safe until someone calls its raw query method with a built string. Search for `raw`, `extra`, `whereRaw`, `query(` and `execute(`. For `LIKE`, bind the value and escape `%` and `_` inside it. Give the app's database user only the rights it needs, so a hole that slips through cannot drop tables.

## NoSQL injection
A JSON body can turn a value into an operator. `{"password": {"$ne": ""}}` matches every user.
```js
// hole
User.findOne({ email: req.body.email, password: req.body.password });
// fixed, force the type before the query
const email = String(req.body.email);
```
Validate the shape of every body with a schema. Never pass a request object straight into a query, and never use `$where` with user input.

## OS command injection
```python
# hole
subprocess.run("convert " + name + " out.png", shell=True)
# fixed, no shell, a list of arguments, a full path checked first
subprocess.run(["convert", safe_path, "out.png"], check=True)
```
```js
// hole
exec(`git log ${branch}`);
// fixed, no shell, the name checked first and never starting with a dash
if (!/^[A-Za-z0-9][A-Za-z0-9._\/-]*$/.test(branch)) throw new Error("bad branch name");
execFile("git", ["log", branch, "--"], callback);
```
Best is no command at all. Use a library for images, archives and PDFs. If a command must run, pass arguments as a list with no shell, put `--` before file names from users so they cannot be read as options, and allow list what the value may be. Git reads anything after `--` as a file path, so a branch name goes before it and the check has to refuse a leading dash.

## Path traversal
```python
# hole
return send_file("/srv/invoices/" + request.args["file"])
# fixed, resolve and confirm it stays inside the base folder
base = Path("/srv/invoices").resolve()
target = (base / request.args["file"]).resolve()
if not target.is_relative_to(base):
    abort(404)
return send_file(target)
```
Better still, never take a file name from the user. Take an id, look the path up in the database and check the owner. The same care applies when unpacking archives, since an entry can be named `../../etc/cron.d/x`.

## Server side request forgery
The server fetches an address the user supplies. Link previews, webhooks, image import, PDF rendering. The attacker points it inward, at the cloud metadata address `169.254.169.254`, at `localhost` or at an internal admin panel.
1. Allow list hosts when the feature permits it.
2. Otherwise resolve the name and refuse private, loopback, link local and metadata ranges, for IPv4 and IPv6.
3. Connect to the address you checked, not to the name again, or a second DNS answer slips past the check.
4. Allow only `http` and `https`, and do not follow redirects without checking each hop the same way.
5. Run the fetcher with no access to the internal network where you can, and never return the raw response or the error text to the user.

## Template injection
```python
# hole, the user's text is the template
render_template_string("Hello " + name)
# fixed, the user's text is a value
render_template_string("Hello {{ name }}", name=name)
```
Never build a template from user input. If users must write templates, such as email layouts, use a sandboxed, logic free engine.

## Unsafe deserialization
Never load `pickle`, PHP `unserialize`, Java serialized objects or YAML with a full loader from anything a user can touch, including cookies and cache entries. Use JSON, or `yaml.safe_load`, and validate the shape.

## Validation, and what it is for
Validate input at the edge by type, length, range and format, with an allow list. It cuts off nonsense and narrows the attack. It is the second line. The first line is always the safe API at the sink. Deny lists of bad characters lose.

## Rules that matter
- Fix at the sink. Cleaning the input at one entry point leaves the next entry point open.
- Errors go to the log. A database error shown to the user is a map for the attacker.
- Prove a hole in a local copy with a harmless input such as a single quote. Never run a data stealing payload, and never test against production.
- Each fix gets a test that sends the attack string and expects a clean refusal or a correct result.

## Check your work
```python
def test_search_is_not_injectable(client):
    r = client.get("/orders", query_string={"customer": "x' OR '1'='1"})
    assert r.status_code == 200 and r.json["orders"] == []
```
Run the code scan again and read every remaining lead. Each is either fixed or noted as safe with the reason.

## Output format
1. Findings table. Sink, file and line, the input that reaches it, level.
2. Per finding, the unsafe code, the safe code and the test.
3. Sinks checked and found safe, with the reason.
4. Second line controls added. Validation, database rights, network limits.
5. Not checked.

## Related skills
`xss-prevention` for injection into HTML. `code-security-review` for the script that lists sinks. `file-upload-security` for files. `llm-app-security` for prompt injection, which is the same mistake with a language model as the interpreter.

## Limits
Reading code finds the direct cases. Second order injection, where a stored value is used unsafely much later, needs someone to follow the data through the system. A scanner can add coverage on a test copy.
