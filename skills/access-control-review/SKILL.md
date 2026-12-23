---
name: access-control-review
description: Finds and fixes broken access control, the top web application risk, where one user can read or change another user's data or reach admin functions. Builds a matrix of roles against actions, tests every endpoint with two accounts, and fixes IDOR, missing function level checks, mass assignment and tenant leaks. Use when asked to check for IDOR, broken access control, privilege escalation, insecure direct object references or multi tenant data leaks, when reviewing permissions or roles in an app, or when a user reports seeing someone else's data.
metadata:
  version: 1.0.0
---

# Access control review

Broken access control is number one in the OWASP Top 10 because scanners cannot see it and one missing line causes it. The question at every endpoint is the same. This user is logged in, but may they do this, to this record?

**Source.** The two account test the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on every client portal and app before launch.

## Before you start (restate in four lines)
1. The roles. Visitor, customer, staff, admin, and any tenant or team structure.
2. The things users own. Orders, invoices, files, projects, messages.
3. Where the checks are meant to live. Middleware, a policy class, each handler.
4. A test setup with two normal accounts and one admin, in a copy of the app or a test tenant.

## Step 1. Build the matrix
List every endpoint from the router, not from the menus. For each, write who may call it and on which records.

| Endpoint | Visitor | Customer | Staff | Admin | Record rule |
|---|---|---|---|---|---|
| `GET /orders/{id}` | no | own | all | all | order belongs to the caller |
| `POST /orders/{id}/refund` | no | no | yes | yes | staff of the same shop |
| `GET /admin/users` | no | no | no | yes | none |
| `GET /files/{name}` | no | own | all | all | file belongs to the caller |

Empty cells are findings in waiting. If nobody can say who may call it, it is probably open.

## Step 2. Test with two accounts
Log in as user A and as user B in two browsers. For every endpoint with an id, take an id that belongs to A and request it as B.

| Test | How | A hole when |
|---|---|---|
| Other user's record | B requests A's id | B gets the data or the change succeeds |
| Other verbs | Try `PUT`, `PATCH`, `DELETE` on an address the screen only reads | The write works |
| No login | Repeat the request with no cookie or token | Anything but 401 or a login redirect |
| Lower role | A customer calls a staff or admin address directly | It works because only the menu hid it |
| Other tenant | A user of company X requests a record of company Y | Data crosses the tenant line |
| Hidden fields | Add `role`, `is_admin`, `user_id`, `price`, `tenant_id` to a create or update body | The server saves it |
| Indirect ids | Change an id in a nested address, a query, a JSON body, a file name, an export job | Any of them is trusted |
| Old or other version | Call `/api/v1/...` when the screen uses v2 | The old route lacks the check |
| Step skipping | Call the last step of a flow directly | It runs without the earlier checks |

Run these in a test setup with your own accounts. Never against other people's records in production.

## Step 3. Read the code for the same thing
For each handler find the line that answers "is this record the caller's". A lookup by id alone is the pattern to hunt.
```python
# hole
invoice = Invoice.objects.get(id=invoice_id)

# fixed, the owner is part of the query
invoice = get_object_or_404(Invoice, id=invoice_id, customer=request.user.customer)
```
```js
// hole
const order = await Order.findByPk(req.params.id);

// fixed
const order = await Order.findOne({ where: { id: req.params.id, userId: req.user.id } });
if (!order) return res.sendStatus(404);
```
```php
// WordPress hole, logged in is not the same as allowed
add_action( 'wp_ajax_delete_report', 'delete_report' );

// fixed
function delete_report() {
    check_ajax_referer( 'delete_report' );
    $id = absint( $_POST['id'] );
    if ( ! current_user_can( 'edit_post', $id ) ) { wp_send_json_error( null, 403 ); }
    wp_delete_post( $id );
}
```

## Step 4. Fix the pattern, not the line
- **Deny by default.** A route with no stated rule refuses everyone. New routes must opt in.
- **One place for rules.** A policy layer or scoped queries that every handler goes through, so a new handler cannot forget.
- **Scope every query by owner or tenant.** Put the owner in the lookup, as above. For multi tenant apps consider row level security in the database as a second wall.
- **Never trust the browser for identity or role.** The user id comes from the session. Role, price and owner fields are not accepted from a request. Use an allow list of fields per action.
- **Answer 404 for records the caller may not see.** A 403 confirms the record exists.
- **Random ids help but are not access control.** A UUID can leak in a link, a log or a referrer.
- **Files too.** Private uploads are served by a handler that checks the owner, or by short lived signed links. Never from a public folder with a guessable name.

## Step 5. Lock it in with tests
For each rule in the matrix write one test with the wrong user that expects a refusal. These tests are what keeps the hole from coming back with the next feature.
```python
def test_customer_cannot_read_another_customers_invoice(client, invoice_of_a, user_b):
    client.force_login(user_b)
    assert client.get(f"/invoices/{invoice_of_a.id}/").status_code == 404
```

## Rules that matter
- Hiding a button is not a check. Every check is on the server.
- Check on every request, not once at login.
- Admin functions get their own guard and their own log line for each use.
- A finding here is at least High. Other users' data is reachable by any account.

## Check your work
The matrix has no empty cell. Each cell marked no or own has a failing request to show for it, and a test. The two account tests are repeated after the fix.

## Output format
1. The matrix.
2. Findings. Endpoint, the request that worked and should not have, what it exposed, level.
3. The fix per finding and the shared pattern put in place.
4. The tests added.
5. Endpoints not tested and why.

## Related skills
`authentication-security` for who the caller is. `api-security` for the same problem on APIs. `code-security-review` for the wider review. `threat-model` to set the rules before the build.

## Limits
The review covers the endpoints that were listed. Routes added by plugins, background jobs and admin tools are often missed, so list them on purpose. Business rules only the owner knows, such as who may approve what, have to come from the owner.
