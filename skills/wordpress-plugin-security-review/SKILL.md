---
name: wordpress-plugin-security-review
description: Security review of WordPress plugin and theme code, your own or one you are about to install. Checks every entry point for capability checks and nonces, every query for prepare, every output for escaping, every input for sanitizing, plus file handling, REST routes, AJAX actions, shortcodes and options. Use when writing or reviewing a WordPress plugin or theme, before submitting to the plugin directory, when asked to check a plugin for vulnerabilities or whether a plugin is safe to install, or when fixing a reported plugin vulnerability such as missing authorization, CSRF, SQL injection or XSS.
metadata:
  version: 1.0.0
---

# WordPress plugin security review

Nearly every WordPress plugin hole is one of four missing lines. No capability check, no nonce, no `prepare`, no escaping. This review walks every door into the plugin and looks for those four.

**Source.** The checklist the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) uses on our own plugins and on any plugin a client asks us to install.

## Before you start (restate in three lines)
1. The plugin or theme, its version and where the code comes from.
2. Whether you review to fix it, or to decide whether to install it.
3. What it does. Forms, uploads, custom tables, REST, payments, user data.

## Step 1. List every door
```
grep -rnE "add_action\(\s*['\"]wp_ajax_|admin_post_|register_rest_route|add_shortcode|admin_init|add_menu_page|add_submenu_page|init['\"]|template_redirect|\\\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)" --include="*.php" .
```
| Door | Who can reach it |
|---|---|
| `wp_ajax_{action}` | Any logged in user, including a subscriber |
| `wp_ajax_nopriv_{action}` | Anyone on the internet |
| `admin_post_{action}`, `admin_post_nopriv_{action}` | The same split |
| `register_rest_route` | Whoever `permission_callback` allows. `__return_true` means everyone |
| `admin_init` and `init` hooks | Run on every request. `admin_init` also runs for `admin-ajax.php`, so for anyone |
| Shortcodes | Anyone who can write a post, usually contributors and up |
| Admin menu pages | Users with the capability named when the page was added. Its form handler needs its own check |
| Direct file access | Anyone, if a file does work when called directly |

`is_admin()` says the request is for an admin page. It says nothing about the user. It is not a permission check.

## Step 2. Four questions per door
| Question | WordPress answer |
|---|---|
| May this user do this? | `current_user_can( 'manage_options' )` or a capability that fits, with the object id where one exists, such as `current_user_can( 'edit_post', $id )` |
| Did the user mean to do it? | A nonce. `check_ajax_referer`, `check_admin_referer`, or `wp_verify_nonce`. REST uses the `X-WP-Nonce` header with cookie login |
| Is the input what it claims? | Sanitize by type on the way in. Unslash first |
| Is the output safe where it lands? | Escape late, at the echo |

A nonce is not a permission check. It proves intent, not rights. Both are needed.

## The fixed shape of an AJAX handler
```php
add_action( 'wp_ajax_myplugin_save', 'myplugin_save' );
function myplugin_save() {
    check_ajax_referer( 'myplugin_save', 'nonce' );
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_send_json_error( 'Not allowed', 403 );
    }
    $title = sanitize_text_field( wp_unslash( $_POST['title'] ?? '' ) );
    $id    = absint( $_POST['id'] ?? 0 );
    update_post_meta( $id, '_myplugin_title', $title );
    wp_send_json_success();
}
```
And a REST route.
```php
register_rest_route( 'myplugin/v1', '/report/(?P<id>\d+)', array(
    'methods'             => 'GET',
    'callback'            => 'myplugin_get_report',
    'permission_callback' => function ( $request ) {
        return current_user_can( 'edit_post', (int) $request['id'] );
    },
    'args'                => array( 'id' => array( 'sanitize_callback' => 'absint' ) ),
) );
```

## Input and output functions
| Data | In | Out |
|---|---|---|
| Plain text | `sanitize_text_field` | `esc_html` |
| Multi line text | `sanitize_textarea_field` | `esc_textarea`, or `esc_html` with `nl2br` |
| HTML from editors | `wp_kses_post` | `wp_kses_post` |
| Attribute | `sanitize_text_field` | `esc_attr` |
| Address | `esc_url_raw` | `esc_url` |
| Integer | `absint`, `intval` | `(int)` |
| Email | `sanitize_email` plus `is_email` | `esc_html` |
| File name | `sanitize_file_name` | |
| Key or slug | `sanitize_key` | `esc_attr` |
| Value inside script | | `wp_json_encode`, or `wp_localize_script` and `wp_add_inline_script` |
| Translated strings | | `esc_html__`, `esc_attr__`, `esc_html_e` |

## Database
```php
// hole
$wpdb->get_results( "SELECT * FROM {$wpdb->prefix}myplugin WHERE status = '{$_GET['status']}'" );
// fixed
$wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}myplugin WHERE status = %s", $status ) );
```
Every query with a variable goes through `prepare` with `%s`, `%d` or `%i` for identifiers. `esc_sql` alone is not enough, and never for numbers without quotes. `LIKE` values go through `$wpdb->esc_like` first. `ORDER BY` columns come from an allow list. Prefer `$wpdb->insert`, `update` and `delete`, which prepare for you.

## Other things to read for
- **Files.** Uploads through `wp_handle_upload` with a mime allow list. No `include`, `file_get_contents`, `unlink` or `fopen` on a path built from a request. Check for `../` and keep inside one folder.
- **Dangerous functions.** `eval`, `unserialize` on stored or request data, use `maybe_unserialize` only on values the site wrote itself. `extract`, `call_user_func` with a request value, `system`, `exec`, `shell_exec`.
- **Redirects.** `wp_safe_redirect`, not `wp_redirect`, when the target comes from a request.
- **Outgoing requests.** `wp_safe_remote_get` for addresses a user supplies.
- **Options and settings.** A settings form that can change any option name is an admin takeover. Allow list the option names. Never let it touch `default_role` or `users_can_register`.
- **Privilege checks on user actions.** Code that creates or edits users, or sets a role from input.
- **Secrets.** No API keys in the code. No keys printed into page source.
- **Direct access.** `defined( 'ABSPATH' ) || exit;` at the top of every PHP file.
- **Uninstall.** Removes its data only when the user asked for that.

## Deciding whether to install someone else's plugin
| Check | Good sign |
|---|---|
| Last update and tested version | Within months, tested with the current WordPress |
| Active installs and support forum | Many installs, answered threads |
| Vulnerability history | Past holes fixed fast. Look the plugin up in a WordPress vulnerability database |
| Source | The official directory or the vendor's own site. Never a nulled copy |
| What it can do | Its scope fits its job. A slider that asks for file system access is a question |
| The four lines | A quick grep for doors shows nonces and capability checks on each |

## Rules that matter
- Check capability and nonce at the top of the handler, before any work.
- Sanitize in, escape out, both. Escaping happens at the echo, not earlier.
- Test only on a local or staging copy with test users. One per role.
- A hole in someone else's plugin is reported privately to the author or through the directory's security contact, not in a public forum.

## Check your work
With a subscriber account on a staging copy, call each AJAX action and REST route that should be admin only and get a 403. Call each with a valid login and no nonce and get refused. Save the XSS marker from `xss-prevention` in each field and see it escaped on every screen. Run the plugin with `WP_DEBUG` on and the Plugin Check tool if it is going to the directory.

## Output format
1. Door table. Hook or route, who can reach it, capability check, nonce, verdict.
2. Findings, worst first. File and line, what a subscriber or a visitor could do, the fix.
3. The patched code per finding.
4. For an install decision, a clear yes, yes with conditions, or no, with the reasons.
5. Not reviewed. Bundled libraries, minified scripts, paid add ons.

## Related skills
`wordpress-hardening` for the site around the plugin. `xss-prevention`, `injection-prevention` and `access-control-review` for the general form of each hole. `code-security-review` for its script, which also flags open WordPress hooks. `file-upload-security` for upload features.

## Limits
A read through finds missing checks. It does not prove the logic of a complex plugin, such as a membership or payment flow, is right. Bundled third party libraries need `dependency-audit`. Obfuscated or encoded plugin code cannot be reviewed and should not be installed.
