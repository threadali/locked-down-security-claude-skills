---
name: backup-and-recovery
description: Backup and recovery plan for a website, app or server that actually restores when it is needed. Sets what to back up, how often, how many copies and where, protects backups from ransomware and from the attacker who has the server, and runs a real restore test with timings. Use when setting up backups for a site, a WordPress install, a database or a server, when asked for a backup strategy, a disaster recovery plan or the 3-2-1 rule, when backups exist but were never tested, or after an incident showed the backups were not good enough.
metadata:
  version: 1.0.0
---

# Backup and recovery

A backup is only worth what its last restore proved. Most sites have a backup job. Few have ever restored from it, and fewer keep a copy the attacker cannot delete.

**Source.** The backup setup the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) puts on client sites, shaped by the restores we have had to do.

## Before you start (restate in four lines)
1. What exists. Files, databases, uploads, config, mail, DNS records.
2. How much work may be lost at most. An hour of orders, a day of posts.
3. How long the site may be down.
4. What backs up today, to where, and when someone last restored from it.

## Step 1. Set two numbers
| Number | Question | Decides |
|---|---|---|
| Recovery point | How much recent data can we lose? | How often to back up |
| Recovery time | How long can it take to be back? | Where copies live and how the restore is done |

A brochure site can lose a day and be down for hours. A shop cannot lose an order, so its database needs frequent or continuous backup.

## Step 2. List what has to be in it
| Item | Note |
|---|---|
| Database | A proper dump or snapshot, not a copy of live data files |
| Uploaded files and media | Often the largest part, and not in version control |
| Code | In version control. The backup holds anything that is not |
| Configuration and secrets | Web server config, environment files, certificates. Encrypted |
| DNS zone and registrar details | An export, and who holds the logins |
| Mail, if hosted with the site | Often forgotten |
| Third party data | What lives only in a service you do not control. Check its export |
| The restore instructions | Stored with the backups and somewhere else |

## Step 3. The 3-2-1-1-0 rule
- **3** copies of the data, the live one included.
- **2** different kinds of storage or providers.
- **1** copy off site, away from the server and its hosting account.
- **1** copy that cannot be changed or deleted for a set time. Object lock or an append only target.
- **0** errors in the last restore test.

A backup in a folder on the same server is not a backup. Neither is a copy the server can delete with its own credentials, since whoever takes the server takes those.

## Step 4. Keep the attacker out of the backups
1. The server pushes with a key that can write new backups but cannot delete or overwrite old ones. Or the backup system pulls, and the server holds no backup credentials at all.
2. Turn on versioning and object lock on the storage bucket.
3. The backup account is separate from the hosting account, with its own two factor login.
4. Encrypt backups before they leave the server. Keep the key somewhere that survives losing the server, such as a password manager shared by two people.
5. Never store backups under the web root. A public `backup.zip` is how many sites leak their whole database.

## Step 5. Schedule and retention
| Kind | A starting point |
|---|---|
| Database of an active site | Hourly, or continuous log shipping for a shop |
| Database of a quiet site | Daily |
| Files and uploads | Daily, incremental |
| Full server snapshot | Weekly, and before every big change |
| Keep | 7 daily, 4 weekly, 12 monthly |

Keep enough history to reach back before a break in that went unnoticed for weeks. A site with only seven daily copies has seven copies of the malware.

## Commands
```
# MySQL or MariaDB, consistent dump without locking InnoDB tables
mysqldump --single-transaction --routines --triggers shop | gzip > shop-$(date +%F).sql.gz

# PostgreSQL
pg_dump -Fc shop > shop-$(date +%F).dump

# WordPress with WP-CLI
wp db export - | gzip > db-$(date +%F).sql.gz
tar -czf uploads-$(date +%F).tar.gz wp-content/uploads

# Encrypted, deduplicated, off site, with restic
restic -r s3:s3.example.com/site-backups backup /var/www /etc/nginx /srv/dumps
restic -r s3:s3.example.com/site-backups forget --keep-daily 7 --keep-weekly 4 --keep-monthly 12 --prune
restic -r s3:s3.example.com/site-backups check
```
Keep database passwords out of the command line. Use an option file readable only by the backup user. On managed hosting, use the host's backups as one copy and add your own second copy elsewhere.

## Step 6. The restore test
Do it now, then every quarter, and after every change to the setup.
1. Bring up an empty server or a local machine. Not the live one.
2. Follow the written instructions only. Fix the instructions wherever you had to think.
3. Restore files and database from the off site copy.
4. Start the site and check it. Log in, open a recent order or post, load an uploaded image.
5. Note three things. How long it took, how old the newest restored record is, what was missing.

Compare with the two numbers from step 1. If the restore took six hours and the limit is one, the plan is not done.

## Step 7. Watch it
An alert when a backup job fails, when no new backup has arrived in the expected time, and when the newest backup is much smaller than the one before. Silence is not success. A job that stopped in March looks the same as one that works.

## Rules that matter
- Never test a restore over the live system.
- Deleting old backups by hand, or changing retention, waits for the owner's yes.
- Backups hold everything the site holds. Personal data in them falls under the same rules, including deletion requests and limits on how long it is kept.
- Two people know how to restore, and where the keys are.

## Check your work
A restore test record exists with a date, a time taken and the age of the newest data. The off site copy cannot be deleted with the server's credentials, shown by trying. A failed job raises an alert, shown by breaking one on purpose.

## Output format
1. The two numbers, agreed with the owner.
2. What is backed up, how often, where the copies are, how long they are kept.
3. How the backups are protected. Credentials, lock, encryption, who holds the key.
4. The restore instructions, step by step.
5. The restore test result against the two numbers, and what is still missing.

## Related skills
`security-incident-response` for when the restore is real. `wordpress-malware-cleanup` and `wordpress-hardening` for WordPress sites. `server-hardening` for the server the backups come from. `secrets-scan`, because backups are full of secrets.

## Limits
This is a plan for single sites and small setups. It does not cover high availability, replication across regions or formal continuity standards. Data held only inside third party services is only as safe as their export allows.
