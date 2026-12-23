---
name: wordpress-hardening
description: WordPress security hardening that closes the ways WordPress sites actually get hacked. Covers updates, plugin and theme cleanup, admin accounts and two factor login, login limits, xmlrpc.php, user enumeration, wp-config.php settings, file permissions, blocking PHP in uploads, backups and a firewall, with a script that checks from outside what a site gives away. Use when asked to secure or harden a WordPress or WooCommerce site, run a WordPress security audit or checklist, stop brute force on wp-login, disable XML-RPC, or fix findings from Wordfence, WPScan, Sucuri or a host's security scan.
metadata:
  version: 1.0.0
---

# WordPress hardening

WordPress core is rarely the way in. Sites are hacked through an old plugin, a weak or reused admin password, or a nulled theme. So the order is updates, accounts, then everything else.

**Source.** The hardening pass the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on every WordPress site we take over. We clean up enough hacked ones to know which steps matter.

## Before you start (restate in four lines)
1. The site, the host and the kind of hosting. Shared, managed WordPress, own server.
2. The access you have. Admin login, WP-CLI or SSH, hosting panel, files only.
3. Whether a fresh backup exists and has been restored at least once.
4. Whether the site shows any sign of being hacked already. If yes, stop and use `wordpress-malware-cleanup`.

## Check from outside
```
python scripts/wp_check.py https://example.com/ --authorized
```
About a dozen ordinary requests. No logins and no password tries. It never prints user names or file contents. Real output from the demo site of this pack.

```
WordPress check: http://127.0.0.1:8793/

WARN  Version        The home page names the WordPress version (6.1.1)
WARN  Version        /readme.html is public and confirms the install
INFO  Plugins        2 plugin(s) visible in the page source (contact-form-7, elementor). Check each for updates
WARN  Users          The REST API lists 2 user name(s) to anyone
WARN  Users          /?author=1 redirects to an author page, which reveals a login name
WARN  Login          xmlrpc.php answers. It lets an attacker try many passwords in one request
FAIL  Exposed files  The debug log is public at /wp-content/debug.log
FAIL  Exposed files  A backup of wp-config.php is public at /wp-config.php.bak
WARN  Exposed files  /wp-content/uploads/ shows a file listing

0 pass, 8 warn, 3 fail, 2 info
```
The block is shortened by four lines and the fix list. The outside view misses most of what matters, so go on with the inside list.

## Check from inside
With WP-CLI.
```
wp core version && wp core check-update
wp core verify-checksums
wp plugin list --fields=name,status,version,update
wp plugin verify-checksums --all
wp theme list --fields=name,status,version,update
wp user list --role=administrator --fields=ID,user_login,user_email,user_registered
wp config get WP_DEBUG; wp config get DISALLOW_FILE_EDIT
```
Without it, read the same from Dashboard, Updates, Plugins, Users and Site Health.

## The work, in order of what it prevents
1. **Back up first**, files and database, stored off the server.
2. **Update core, plugins and themes.** Turn on automatic updates for minor core releases and for plugins. Test big updates on a staging copy for shops.
3. **Remove what is not used.** Inactive plugins and themes are still reachable files. Keep one default theme as a fallback. Replace plugins with no update in two years or removed from the directory. Remove anything nulled or pirated, it is where backdoors come from.
4. **Clean up admins.** As few as possible. No user named `admin`. Remove accounts of former staff and agencies. Editors and authors get the lowest role that works.
5. **Strong logins.** A password manager made password for every admin, and two factor login for every admin and shop manager.
6. **Limit login attempts** at the server, the CDN or with a plugin. See `rate-limiting-and-bot-protection`.
7. **Block `xmlrpc.php`** unless Jetpack, the mobile app or a remote publishing tool needs it.
8. **Stop user listing.** Close the users endpoint of the REST API to visitors and stop author scans.
9. **Lock `wp-config.php`.** See the settings below.
10. **File rights.** Folders 755, files 644, `wp-config.php` 600 or 640. The web server user owns only what it must write.
11. **No PHP in uploads.** Block script execution in `wp-content/uploads`.
12. **Remove leftovers.** `readme.html`, `license.txt`, `wp-config-sample.php`, old backups and archives in the web root, `debug.log`, phpinfo files, unused installer files.
13. **Headers and HTTPS.** `https-and-tls` and `security-headers`.
14. **A firewall and a file change scan.** A CDN firewall in front, or one security plugin. One, not three.
15. **Backups on a schedule**, off site, with a restore test. See `backup-and-recovery`.

## wp-config.php
```php
define( 'DISALLOW_FILE_EDIT', true );      // no theme and plugin editor in the dashboard
define( 'FORCE_SSL_ADMIN', true );
define( 'WP_DEBUG', false );
define( 'WP_DEBUG_DISPLAY', false );
define( 'WP_AUTO_UPDATE_CORE', 'minor' );
// define( 'DISALLOW_FILE_MODS', true );   // also blocks installs and updates from the dashboard. Only with updates handled by deploy
```
Fresh salts end every session. Do it after cleaning up accounts.
```
wp config shuffle-salts
```
The database user needs rights on this one database only. A custom table prefix adds little. Do not spend time on it.

## Server rules
Apache, in the root `.htaccess` above the WordPress block.
```apache
<Files xmlrpc.php>
    Require all denied
</Files>
<FilesMatch "^(wp-config\.php|readme\.html|license\.txt|.*\.(bak|save|sql|log|swp))$">
    Require all denied
</FilesMatch>
# matches the whole path, so files inside .git are covered too
RedirectMatch 404 "/\.(?!well-known)"
Options -Indexes
```
And a `.htaccess` inside `wp-content/uploads`.
```apache
<FilesMatch "\.(php|phtml|phar)$">
    Require all denied
</FilesMatch>
```
Nginx.
```nginx
location = /xmlrpc.php { deny all; }
location ~* ^/wp-content/uploads/.*\.(php|phtml|phar)$ { deny all; }
location ~* /(wp-config\.php|readme\.html|license\.txt)$ { deny all; }
location ~* \.(bak|save|sql|log|swp)$ { deny all; }
location ~ /\.(?!well-known) { deny all; }
autoindex off;
```
User listing, in a small must use plugin.
```php
add_filter( 'rest_endpoints', function ( $endpoints ) {
    if ( ! is_user_logged_in() ) {
        unset( $endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
    }
    return $endpoints;
} );
add_action( 'template_redirect', function () {
    if ( is_author() && ! is_user_logged_in() && isset( $_GET['author'] ) ) { wp_safe_redirect( home_url(), 301 ); exit; }
}, 1 ); // runs before the WordPress redirect that reveals the login name
remove_action( 'wp_head', 'wp_generator' );
```

## What is not worth the time
Hiding the login address, hiding that the site runs WordPress, and changing the table prefix stop no real attack. They only cut log noise. Do them last or not at all, and never in place of updates and two factor login.

## Rules that matter
- Back up before any change. Test on staging for shops.
- Deleting a plugin, a theme or a user waits for the owner's yes. Deactivate first and offer that as the reversible step. Reassign a user's content before removing the account.
- One security plugin. Several fight each other and slow the site.
- A checksum mismatch in core or an unknown admin is not a hardening task. It is a hack. Switch to `wordpress-malware-cleanup`.

## Check your work
Run the script again and see the warnings gone or explained. Run `wp core verify-checksums` clean. Log in as an admin with two factor. Try six wrong passwords on a test account and see the limit. Load the shop or the main forms to see nothing broke.

## Output format
1. State before. Versions, plugin and theme counts with pending updates, admin count, the script output.
2. Changes made, in the order above, each with its check.
3. State after, with the script output.
4. Waiting for the owner. Plugins to replace, users to remove, a two factor rollout.
5. Not checked, and the date of the next review.

## Related skills
`wordpress-malware-cleanup` when the site is already hacked. `wordpress-plugin-security-review` for custom plugin and theme code. `backup-and-recovery`, `security-headers`, `https-and-tls` and `rate-limiting-and-bot-protection` for the layers around WordPress.

## Limits
The script sees only what a visitor sees. Plugin holes, weak passwords and malware are invisible from outside. Version checks say an update exists, not which hole it closes. For that, read the plugin's changelog or a vulnerability database for WordPress.
