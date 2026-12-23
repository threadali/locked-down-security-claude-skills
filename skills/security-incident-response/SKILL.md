---
name: security-incident-response
description: Step by step response to a security incident so the damage stops, the evidence survives and the right people are told on time. Covers triage, containment, evidence, finding the way in, removal, recovery, notification duties and the written review afterwards. Use when a site, server, app or account has been hacked or breached, when an API key or password leaked or was pushed to a public repository, when there is ransomware, defacement, a phishing takeover, unexplained logins or data showing up elsewhere, or when asked for an incident response plan or a breach checklist.
metadata:
  version: 1.0.0
---

# Security incident response

In the first hour of a break in, people do two things that make it worse. They delete the evidence while cleaning, and they change passwords one by one while the attacker still has another way in. This skill sets the order. Contain, preserve, understand, remove, recover, tell, learn.

**Source.** The incident routine of the Rank Arrow team ([rankarrow.com](https://rankarrow.com)), written after handling hacked client sites and leaked keys.

## Before you start (restate in four lines)
1. What was seen, by whom, and when.
2. Which systems and accounts are involved or could be.
3. What data those systems hold. Customer details, payment data, health data, logins.
4. Who decides. One named person leads, and one person keeps the log.

## Step 1. Triage in ten minutes
| Question | Why |
|---|---|
| Is it still going on? | Decides how fast to contain |
| What can the attacker reach from where they are? | Sets the scope |
| Is personal or payment data in reach? | Starts the clock for notices |
| Is there a risk to people's safety or money right now? | Decides whether to take the system offline |

Give it a level. **Severe** means data is leaving or systems are being destroyed now. **High** means a confirmed break in with access to data. **Medium** means a confirmed weakness that was used, with limited reach. **Low** means an attempt that failed. When unsure, pick the higher one.

Start a log now. Time, who, what was seen, what was done. Every action goes in it. Use a channel the attacker cannot read. If mail or chat may be taken over, use phones.

## Step 2. Contain
Stop the spread without destroying what tells you how it happened.

| Situation | Do | Do not |
|---|---|---|
| Server or site taken over | Isolate it. Firewall it off or put up a maintenance page. Take a snapshot | Wipe it, reboot it or restore over it before the snapshot |
| Leaked API key or token | Revoke it at the provider now. Then check the provider's log for use | Only delete it from the code |
| Stolen login | End all sessions, reset the password, check forwarding rules, app passwords and connected apps | Reset only the password |
| Malware on a laptop | Unplug it from the network, leave it switched on if a specialist will look at it | Keep working on it |
| Ransomware | Disconnect affected machines and the backups from the network | Pay or negotiate before legal and insurance advice |
| Ongoing data theft | Block the route. The account, the address, the endpoint | Wait to see what they take |

Contain in one move where you can. Changing one password while the attacker holds three other doors tells them to hurry.

## Step 3. Preserve the evidence
- A snapshot or disk image of each affected system, before any cleaning.
- Logs, copied off the system. Web access and error logs, login logs, database logs, cloud audit trails, CDN and firewall logs, mail logs. Many rotate away in days.
- A list of what was seen. Addresses, file names with their times, account names, the text of any message from the attacker.
- Screenshots with the time visible.

Keep copies where the attacker cannot reach them, and write down who has handled them.

## Step 4. Find out what happened
Answer four questions in order.
1. **How did they get in?** The first event. Read the logs backwards from the first known bad action.
2. **When?** Often long before it was noticed. That date decides which backups are clean.
3. **What did they do and reach?** Files changed, accounts made, data read or copied, other systems touched with the same credentials.
4. **Are they still in?** Extra accounts, keys, scheduled jobs, web shells, forwarding rules, connected apps.

Write what is known, what is assumed and what cannot be known because the logs do not exist. Do not guess in the record.

## Step 5. Remove and recover
1. Close the way in. Patch, remove the vulnerable part, fix the configuration.
2. Remove everything the attacker added. Where a clean rebuild is possible, rebuild. It is more certain than cleaning.
3. Rotate every credential that system could read. All of them, not only the one known to be stolen. Keys, database passwords, tokens, session secrets.
4. Restore from a backup made before the entry date, then apply the fix before going online.
5. Bring it back in steps and watch closely. Logins, outgoing traffic, file changes.

For a WordPress site the detail is in `wordpress-malware-cleanup`.

## Step 6. Tell the people who must know
| Who | When |
|---|---|
| The owner or management | At once |
| The host or cloud provider | Early. They can see more and may have duties of their own |
| The data protection authority | Where personal data of people in the EU or UK is at risk, the law gives 72 hours from becoming aware. Other places have their own rules and deadlines |
| The people affected | Without undue delay when the risk to them is high. Plain words, what happened, what data, what they should do |
| The payment provider or acquiring bank | At once if card data may be involved |
| The cyber insurer | Before spending on recovery. Many policies require it |
| Police | For extortion, fraud or theft |
| Partners whose data or access is involved | As contracts require |

Whether a notice is legally required, and to whom, is a decision for the owner with legal advice. This skill prepares the facts and the draft. Get that advice early. The deadlines run from when the incident was discovered.

A notice says what happened, when, which data, what has been done, what the reader should do and where to ask. It does not guess, blame or play it down.

## Step 7. Review within two weeks
Without blame. The timeline, how they got in, why it was not noticed sooner, what worked, what was slow. Then a short list of changes, each with an owner and a date. The review is done when those are done.

## Common cases, first three moves
| Case | First three moves |
|---|---|
| Key pushed to a public repository | Revoke the key. Read the provider's usage log. Issue a new key through the environment. Then `secrets-scan` |
| Hacked WordPress site | Maintenance mode. Full copy of files, database and logs. Change hosting and database passwords. Then `wordpress-malware-cleanup` |
| Admin mailbox taken over | End sessions and reset with two factor. Remove forwarding rules and connected apps. Warn contacts about messages sent from it |
| Defaced site | Snapshot. Take it offline. Find the changed files and the entry before restoring |
| Customer data found elsewhere | Confirm it is real with a sample. Find which system holds exactly those fields. Start the notice clock |
| Exposed backup or database found by an audit | Block it. Read the access log for downloads. Treat every secret in it as leaked |

## Rules that matter
- Nothing is deleted, wiped or restored before the evidence copy exists.
- Taking a live system offline, paying anyone, and telling customers or authorities are the owner's decisions. Bring the facts and a recommendation.
- No contact with the attacker without legal advice.
- Passwords are changed from a clean device, after the way in is closed.
- The log is kept as it happens, not written afterwards.

## Check your work
The way in is named and closed, or it is stated plainly that it was not found. Every credential in reach has a rotation time in the log. The evidence copies exist and are listed. Each notice duty has a decision and a date. Monitoring is in place for the weeks after.

## Output format
1. Status line. Level, contained or not, data at risk or not.
2. Timeline from the log.
3. What is known, what is assumed, what cannot be known.
4. Actions done and actions open, each with an owner.
5. Notice decisions needed from the owner, with the facts and the deadline for each.
6. After recovery, the review with its change list.

## Related skills
`wordpress-malware-cleanup` and `secrets-scan` for the two most common cases. `server-hardening` and `wordpress-hardening` after recovery. `backup-and-recovery` for the restore. `security-report` to write it up for a client.

## Limits
This is guidance for small and mid sized sites and teams. It is not legal advice and it does not replace a forensic specialist, who should be called for ransomware, payment card data, large data sets or anything likely to end in court.
