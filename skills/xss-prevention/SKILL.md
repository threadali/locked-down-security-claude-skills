---
name: xss-prevention
description: Finds and fixes cross site scripting (XSS) so user input can never run as script in another user's browser. Covers reflected, stored and DOM XSS, escaping by context, safe handling of rich text with a sanitizer, the dangerous APIs in React, Vue, Angular, jQuery and template engines, and the second line of defence. Use when asked to fix or check for XSS, when a scanner or bug report shows a script alert or HTML injection, when rendering user content, comments, markdown or rich text, or when using innerHTML or dangerouslySetInnerHTML.
metadata:
  version: 1.0.0
---

# XSS prevention

Cross site scripting means text from one person runs as code in another person's browser, with that person's login. The cure is to encode output for the place it lands in. Every time, by default.

**Source.** The output rules the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) checks on every template and component that shows user content.

## Before you start (restate in three lines)
1. How pages are built. Server templates, a front end framework, or both.
2. Where user content is shown. Names, comments, search terms, rich text, file names, error messages.
3. Whether a policy header is in place as a second line.

## The three kinds
| Kind | How the input arrives | Where to fix |
|---|---|---|
| Reflected | In the request, echoed in the response. A search term, an error message | Server template |
| Stored | Saved, then shown to others. A comment, a profile name, a support ticket | Server template or component, on output |
| DOM | Never touches the server. Script on the page reads `location` or a message and writes HTML | Front end code |

## Step 1. Find where input meets the page
Search for the places that switch escaping off or write HTML directly.

| Stack | Search for |
|---|---|
| Plain JavaScript, jQuery | `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `.html(`, `.append(` with a string, `eval`, `setTimeout` with a string |
| React | `dangerouslySetInnerHTML`, `href={userValue}` |
| Vue | `v-html` |
| Angular | `bypassSecurityTrustHtml`, `[innerHTML]` |
| Svelte | `{@html}` |
| Django, Jinja | `safe` filter, `mark_safe`, `autoescape off` |
| Twig, Blade, ERB, EJS | `raw`, `{!! !!}`, `html_safe`, `<%-` |
| PHP, WordPress | `echo` of a variable without `esc_html`, `esc_attr`, `esc_url` or `htmlspecialchars` |

The script in `code-security-review` lists most of these. Then check each. Can a user control the value?

## Step 2. Encode for the context
The same value needs a different treatment in each place.

| Where the value lands | Do | Never |
|---|---|---|
| Between tags, `<p>VALUE</p>` | HTML escape. The template engine's default does this | Switch escaping off |
| In an attribute, `title="VALUE"` | Attribute escape and always quote the attribute | Unquoted attributes |
| In `href` or `src` | Allow only `http`, `https` and `mailto` addresses, then attribute escape | Accept `javascript:` or `data:` addresses |
| Inside a script block | Do not. Put the value in a `data-` attribute or a JSON script tag and read it from there | Build script with string joins |
| In CSS | Do not put user values in style blocks. Set a class from an allow list | |
| In a URL parameter | URL encode the value | |
| Inserted by script | `textContent`, `setAttribute`, `createElement` | `innerHTML` with a value |

```js
// hole
result.innerHTML = "Results for " + query;
// fixed
result.textContent = "Results for " + query;
```
```php
// hole
echo '<a href="' . $_GET['next'] . '">' . $_GET['label'] . '</a>';
// fixed
echo '<a href="' . esc_url( $next ) . '">' . esc_html( $label ) . '</a>';
```
Passing server data to script safely.
```html
{{ data|json_script:"page-data" }}
<script src="/static/page.js"></script>
```
```js
const data = JSON.parse(document.getElementById("page-data").textContent);
```
The first block is Django, whose `json_script` filter writes a JSON script tag with the dangerous characters escaped. In other stacks, serialize to JSON and escape `<`, `>` and `&` as unicode escapes before writing it into the tag.

## Step 3. Rich text needs a sanitizer
When users may write HTML or Markdown, escaping is not possible. Sanitize with a maintained library and an allow list of tags and attributes. DOMPurify in the browser, a maintained server side sanitizer for your language on the server. Sanitize the final HTML after Markdown is converted, not the Markdown source. Never write your own with regular expressions. Add `rel="noopener noreferrer"` to links that open a new tab.
```js
element.innerHTML = DOMPurify.sanitize(userHtml, { ALLOWED_TAGS: ["p", "b", "i", "a", "ul", "ol", "li", "br"], ALLOWED_ATTR: ["href"] });
```

## Step 4. DOM sources to distrust
`location.hash`, `location.search`, `document.referrer`, `window.name`, `postMessage` data and anything from `localStorage`. For `postMessage`, check `event.origin` against an exact list before using the data. For redirects built from a parameter, allow only paths on your own site.

## Step 5. Second line
1. A Content-Security-Policy without `'unsafe-inline'`. See `content-security-policy`.
2. `HttpOnly` on session cookies, so a script cannot simply copy them.
3. `X-Content-Type-Options: nosniff`, and user uploads served from another host or as downloads.
4. Trusted Types where the browser supports it, to make unsafe DOM writes fail loudly.

These reduce the damage. They do not replace step 2.

## Rules that matter
- Escape on output, at the place of output. Input filtering cannot know where a value will be shown later.
- Store what the user typed. Encode when showing it.
- Every use of an escaping bypass has a comment saying why the value is safe, or it is a finding.
- Prove a hole with a harmless marker in a local copy. Do not plant scripts on a live site others use.

## Check your work
Enter this in every field and parameter of a local copy, then view every page that shows the value, also the admin screens and emails.
```
"><img src=x onerror=alert(1)>'<b>xss-test</b>
```
The text appears exactly as typed, no bold, no alert, and the page source shows `&lt;` in place of the angle brackets. Add a test per fixed template that renders the marker and asserts the escaped form.

## Output format
1. Findings table. Page or component, the value, kind, context, level.
2. Per finding, the unsafe code and the fix.
3. Rich text handling. Library, allow list, where it runs.
4. Second line in place or missing.
5. Places checked and found safe, and what was not checked.

## Related skills
`content-security-policy` for the second line. `injection-prevention` for the server side cousins. `cookie-session-security` for the cookie flags. `wordpress-plugin-security-review` for escaping in WordPress code.

## Limits
Reading finds the direct cases. Values that travel through several services, old admin screens and emails are easy to miss, so list them on purpose. Browser quirks change, which is why the sanitizer must be a maintained library.
