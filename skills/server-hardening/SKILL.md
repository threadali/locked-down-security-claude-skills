---
name: server-hardening
description: Hardens a Linux web server so the common ways in are closed. Covers updates, SSH keys and no root login, a default deny firewall, fail2ban, least privilege users and file permissions, blocking dotfiles and backups in Nginx and Apache, hiding versions, database exposure, logs and backups. Use when setting up a new VPS or server, when asked to harden or secure a server, Nginx, Apache, SSH or a VPS, when a scan shows open ports, directory listing, server version or exposed files, or after taking over a server someone else built.
metadata:
  version: 1.0.0
---

# Server hardening

Most servers are broken into through a door nobody remembered was open. An old password login, a database listening to the world, a backup in the web folder. This is the short list that closes them.

**Source.** The first hour checklist the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on every server we set up or inherit.

## Before you start (restate in four lines)
1. The system and version, and who has access today.
2. What the server runs and which ports must be public.
3. Whether you have console access from the host's panel if SSH locks you out.
4. Whether there is a recent backup or snapshot.

## Step 0. Do not lock yourself out
Take a snapshot. Keep one SSH session open while you change SSH or the firewall, and test the new setting from a second session before closing the first.

## The checklist, in order
1. **Updates.** Apply all, then turn on automatic security updates.
   ```
   sudo apt update && sudo apt upgrade
   sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades
   ```
2. **A named user with sudo.** No shared logins and no daily work as root.
3. **SSH with keys only.** In `/etc/ssh/sshd_config`, then `sudo sshd -t` and reload.
   ```
   PermitRootLogin no
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   PubkeyAuthentication yes
   MaxAuthTries 3
   AllowUsers deploy
   ```
   Moving SSH to another port cuts log noise. It is not protection.
4. **Firewall, default deny.**
   ```
   sudo ufw default deny incoming
   sudo ufw default allow outgoing
   sudo ufw allow OpenSSH
   sudo ufw allow 80,443/tcp
   sudo ufw enable
   ```
   If the host has its own cloud firewall, set the same rules there.
5. **Find what listens.** `sudo ss -tulpn`. Anything bound to `0.0.0.0` that is not web or SSH is a question. Databases, Redis, Memcached, Elasticsearch and admin panels bind to `127.0.0.1` or a private network.
6. **fail2ban** for SSH and for the web login.
   ```
   sudo apt install fail2ban
   sudo systemctl enable --now fail2ban
   ```
7. **Least privilege.** The web server runs as its own user. The app's database user has rights on its own database only, never root. Site files are owned by a deploy user and readable by the web user. Only upload and cache folders are writable. Files 644, folders 755, config with secrets 640 or 600. Never 777.
8. **Block what should not be served.** See the snippets below.
9. **Hide versions and turn off listings.**
10. **Logs and time.** Logs rotate, the clock is synced, and logins and sudo use are kept. Send logs off the box if you can, since an intruder edits local ones.
11. **Backups.** Automatic, kept off the server, and restored once as a test. A backup that was never restored is a hope.
12. **Remove what is unused.** Old sites, test folders, unused services and accounts.

## Web server snippets
Nginx, inside the `server` block.
```nginx
server_tokens off;
autoindex off;

location ~ /\.(?!well-known) { deny all; }
location ~* \.(sql|bak|old|orig|save|swp|zip|tar|gz|log|ini|env|sh)$ { deny all; }
location ~* ^/(composer\.(json|lock)|package(-lock)?\.json|yarn\.lock|Dockerfile|docker-compose\.yml)$ { deny all; }
location ~* ^/(uploads|files)/.*\.(php|phtml|phar|pl|py|cgi)$ { deny all; }

client_max_body_size 10m;
```
Login rate limits are set up in `rate-limiting-and-bot-protection`.

Apache.
```apache
ServerTokens Prod
ServerSignature Off
Options -Indexes
# matches the whole path, so files inside .git are covered too
RedirectMatch 404 "/\.(?!well-known)"
<FilesMatch "\.(sql|bak|old|orig|save|swp|zip|tar|gz|log|ini|env|sh)$">
    Require all denied
</FilesMatch>
```
PHP, in `php.ini`. `expose_php = Off`, `display_errors = Off`, `log_errors = On`, `allow_url_include = Off`.

Keep secrets and backups outside the web root altogether. A deny rule is the second line, not the first.

## Find trouble that is already there
```
sudo ss -tulpn
sudo last -a | head -n 20
sudo grep -E "Accepted|Failed" /var/log/auth.log | tail -n 30
sudo find /var/www -type f -perm -o+w
sudo find /var/www -type f \( -name "*.sql" -o -name "*.bak" -o -name "*.zip" -o -name ".env" \)
sudo crontab -l; ls /etc/cron.d
cat ~/.ssh/authorized_keys
```
Unknown keys, unknown cron lines, logins from places nobody works from. Any of those and this stops being hardening. Go to `security-incident-response`.

## Rules that matter
- One change, one test, with a second session open.
- Closing a port, removing a user or a service, or deleting a file waits for the owner's yes. Offer disable before delete.
- Never paste a private key or a password into a chat, a ticket or a commit.
- Write down what was changed and where. The next person needs it.

## Check your work
From another machine. A port scan of the host shows only the ports meant to be public. An SSH login with a password is refused. A request for `/.env` and `/.git/HEAD` returns 403 or 404. A request for a missing page shows no version. The site check script in `website-security-audit` covers the web part.

## Output format
1. State before. System, open ports, who can log in, what was found.
2. Changes made, in order, each with the command or config and the test.
3. State after, checked from outside.
4. Left open and why, with an owner for each.
5. How to get back in if something fails. Console access and the snapshot name.

## Related skills
`https-and-tls` and `security-headers` for the web layer. `rate-limiting-and-bot-protection` for login abuse. `backup-and-recovery` for the backup plan. `security-incident-response` when signs of a break in turn up.

## Limits
This is a baseline for a single Linux server running a website. It is not a compliance benchmark and does not cover containers, orchestration or cloud account settings.
