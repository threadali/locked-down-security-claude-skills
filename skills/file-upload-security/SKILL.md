---
name: file-upload-security
description: File uploads handled so a user can never upload something that runs on the server, attacks other users or fills the disk. Checks type by content, renames files, stores them outside the web root, limits size, serves them safely and controls who can download them. Use when building or reviewing a file upload, image upload, avatar, attachment or import feature, when asked how to validate uploaded files or stop a web shell upload, or when a scanner or review reports unrestricted file upload.
metadata:
  version: 1.0.0
---

# File upload security

An upload form is the one place where a stranger puts a file on your server. If that file can be run, the server is theirs. If it can be opened by other users as a page, their sessions are.

**Source.** The upload rules the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) builds into every form that takes a file, after cleaning up sites that had none.

## Before you start (restate in four lines)
1. What users upload and why. Avatars, documents, spreadsheets for import, media.
2. Who may upload and who may download.
3. Where files are stored now and how they are served.
4. What processes the file afterwards. Image resize, PDF preview, CSV import, virus scan.

## The rules, in order of importance
1. **Never let an upload be executed.** Store files outside the web root, or on separate object storage. If they must sit under the web root, switch off script execution for that folder.
2. **Generate the stored name.** A random id plus an extension from your own allow list. The user's file name is kept as text in the database for display only. This ends path traversal, double extensions such as `photo.php.jpg`, overwriting other files and odd characters in one move.
3. **Allow list the types.** By extension and by content. Read the first bytes to confirm the type. Never trust the `Content-Type` the browser sends.
4. **Limit size and count.** At the proxy, in the app and per user. Limit image dimensions too, since a small file can unpack to a huge picture.
5. **Check who may upload and who may download.** Login, role, and ownership on every download. See `access-control-review`.
6. **Serve safely.** From a separate host name with no cookies, or with `Content-Disposition: attachment`, the correct `Content-Type` and `X-Content-Type-Options: nosniff`.
7. **Treat the content as hostile when you process it.** Re-encode images, which also strips hidden data. Parse documents in a worker with tight limits.

## Types that bite
| Type | Risk | Handling |
|---|---|---|
| `.php`, `.phtml`, `.phar`, `.jsp`, `.aspx`, `.cgi`, `.py`, `.sh` | Runs on the server | Never allowed |
| `.html`, `.htm`, `.xhtml`, `.svg`, `.xml` | Runs script in the visitor's browser on your origin | Refuse, or serve as a download from another host. Convert SVG to PNG |
| `.htaccess`, `web.config`, `.user.ini` | Changes how the folder is served | Never allowed. The generated name prevents it |
| Office files with macros, `.docm`, `.xlsm` | Attack the person who opens them | Refuse, or scan and warn |
| `.zip`, `.tar` | Path traversal inside entries, huge unpacked size | Check every entry path and the total size before unpacking |
| `.csv` for export to others | Cells starting with `=`, `+`, `-` or `@` run as formulas in a spreadsheet | Prefix such cells with a single quote on export |
| `.pdf` | Mostly safe to store. Renderers have holes | Serve as download, render in a sandbox |
| Images | Parser holes, hidden location data | Re-encode with a maintained library, strip metadata |

## A safe handler
```python
import secrets
from pathlib import Path

ALLOWED = {b"\xff\xd8\xff": ".jpg", b"\x89PNG\r\n\x1a\n": ".png", b"%PDF-": ".pdf"}
MAX_BYTES = 5 * 1024 * 1024
STORE = Path("/srv/app-uploads")          # outside the web root

def save_upload(file, user):
    head = file.read(16)
    file.seek(0)
    ext = next((e for sig, e in ALLOWED.items() if head.startswith(sig)), None)
    if ext is None:
        raise ValueError("This file type is not allowed")
    data = file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("The file is too large")
    name = secrets.token_hex(16) + ext
    (STORE / name).write_bytes(data)
    return Upload.objects.create(owner=user, stored_name=name, shown_name=file.name[:200], size=len(data))
```
The download handler looks the record up by id and owner, then streams the file with `Content-Disposition: attachment` and the type from your own table.

## Server settings
```nginx
client_max_body_size 10m;
location ^~ /uploads/ {
    location ~* \.(php|phtml|phar|pl|py|cgi|sh)$ { deny all; }
    add_header X-Content-Type-Options "nosniff" always;
    add_header Content-Security-Policy "default-src 'none'; sandbox" always;
}
```
```apache
# .htaccess inside the uploads folder
<IfModule mod_php.c>
    php_flag engine off
</IfModule>
<FilesMatch "\.(php|phtml|phar|pl|py|cgi|sh)$">
    Require all denied
</FilesMatch>
```
With object storage, keep the bucket private, give uploads through short lived signed links limited by size and type, and downloads the same way. Never make the whole bucket public for convenience.

## Malware scanning
Scan when users download each other's files or staff open them. ClamAV or the scanning service of your storage provider. Hold the file as pending until the scan returns. A scan is a filter, not a guarantee, so the rules above still apply.

## Rules that matter
- Every check runs on the server. A file picker filter in the browser is a convenience.
- The user's file name is never used in a path.
- An upload endpoint needs a login unless there is a strong reason, and then a rate limit and a challenge.
- Test with harmless files only. A text file renamed to `.php` that prints a word proves the point.

## Check your work
Upload each of these in a test setup and see every one refused or made harmless. A script file with an image extension. An image with a script extension. A file named `../../x.jpg`. A file over the size limit. An SVG with a script inside. Then request the stored address of a good upload directly, logged out and as another user, and get refused.

## Output format
1. The upload points found, with who can reach each.
2. Per upload point, the rules above as pass or fail.
3. The code and server changes.
4. The test uploads and their results.
5. Files already on disk that break the new rules, listed for the owner to decide.

## Related skills
`access-control-review` for download rights. `injection-prevention` for path traversal and archive handling. `server-hardening` for the folder rules. `wordpress-hardening` for the WordPress uploads folder.

## Limits
Content checks by first bytes can be fooled by files that are valid as two types at once, which is why storage and serving rules come first. This skill does not replace a malware scanner or a review of the libraries that parse the files.
