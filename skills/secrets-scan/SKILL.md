---
name: secrets-scan
description: Finds API keys, passwords, tokens and private keys left in code, config and git history, then walks through the cleanup in the right order. Includes a script that scans a folder and its git history and masks what it finds. Covers rotating a leaked key, removing it from history, moving secrets to environment variables or a secret manager, and blocking the next leak with a pre commit check. Use when asked to scan for secrets or hardcoded credentials, when a key was committed or pushed to GitHub by mistake, when a .env file is in the repository, or when asked how to store API keys safely.
metadata:
  version: 1.0.0
---

# Secrets scan

A key in a repository is a key shared with everyone who can ever read that repository, and with every bot that scrapes public code within minutes of a push. This skill finds them, and then does the cleanup in the one order that works. Rotate first, remove second.

**Source.** The secret check the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs before any repository is shared, handed over or made public.

## Before you start (restate in three lines)
1. The folder to scan, and whether its git history is in scope.
2. Who can read the repository now and who could in the past. Public, a team, former staff, an agency.
3. Whether you may rotate keys, or only report.

## Run the scan
```
python scripts/secret_scan.py .
python scripts/secret_scan.py . --history
python scripts/secret_scan.py . --json --strict
```
It reads files on disk and, with `--history`, every line ever added in git. It sends nothing anywhere. A value is never shown in full. Real output on the made up project of this pack, whose keys are fake.

```
Secret scan: tmp/leaky-app (7 files read)

WARN  Secret in an env file (MAIL_PASSWORD)    Wint... (15 characters)    .env:2
WARN  Secret in an env file (API_TOKEN)        0A1b... (30 characters)    .env:3
FAIL  Password in a connection address         Tr0u... (17 characters)    config.py:2
FAIL  Stripe live key                          sk_l... (32 characters)    config.py:3
FAIL  AWS access key id                        AKIA... (20 characters)    config.py:4
WARN  .gitignore has no rule for .env files

3 likely secret(s), 2 to look at, 1 note(s)
A secret that reached a shared repository is leaked. Rotate it first, then remove it from the code.
```
It knows the key formats of the common providers, private key blocks, passwords inside connection addresses, and assignments to names such as password, secret and token. It also reports `.env` files and key stores that git tracks. For a deeper sweep of a large history, the open source tools gitleaks and trufflehog know several hundred formats.

## Sort the hits
| Hit | Real when | Usually harmless when |
|---|---|---|
| Provider key with a known format | Almost always | It is in the provider's own documentation example |
| Password in a connection address | The host is real | The host is `localhost` with a development password |
| Assignment to a secret looking name | The value is random looking or a real word password | It is a placeholder, a test fixture or a variable name |
| JSON web token | It is not expired and comes from production | It is an expired sample |
| `.env` tracked by git | Always a finding, whatever is in it today | Never |

Check a hit by its context, never by trying the key against the provider.

## The cleanup order
1. **Rotate.** Create a new key at the provider, put it where the app reads it, deploy, then revoke the old one. For a key that was public, revoke first and accept the short outage.
2. **Check for use.** Read the provider's access log or billing for calls you cannot explain, from the leak date on. If there are any, go to `security-incident-response`.
3. **Remove from the current code.** Read the value from the environment or a secret manager.
4. **Decide about history.** After rotation the old value is dead, and for a private repository that is usually enough. Rewriting history with `git filter-repo` changes every commit id and breaks every clone and open pull request, so it needs the whole team's agreement. It never replaces rotation, because copies, forks and caches already exist.
5. **Block the next one.** See below.

Rotation is the fix. Deleting the line and pushing again fixes nothing, since the old commit still holds it.

## Where secrets belong
| Place | Use |
|---|---|
| Environment variables set by the host or the deploy system | The default for most apps |
| A secret manager, such as the cloud provider's own or Vault | Teams, rotation, audit trail |
| A local `.env` that git ignores, with a `.env.example` holding names only | Development |
| CI secret settings | Builds and deploys |
| Never | Source code, client side code, a wiki, a chat, a ticket, a screenshot |

Anything shipped to a browser or a mobile app is public, whatever the variable is called. Keys that must be used from a browser are the provider's publishable kind, restricted by domain.

```
# .gitignore
.env
.env.*
!.env.example
*.pem
*.key
```

## Block the next leak
- A pre commit hook that runs a scanner on staged changes. gitleaks has one ready made.
- The same scan in CI, so a skipped hook is still caught. The script's `--strict` flag exits with 1 on any hit.
- Secret scanning and push protection switched on at the git host.
- Keys with the smallest scope and an expiry, so a leak is worth less.
- Separate keys per environment. A development key never opens production.

## Rules that matter
- Never print, paste or commit a found secret, also not in the report. Mask it.
- Never test a found key by calling the provider with it.
- Rotating a production key can break a live site. Plan the swap, tell the owner, and have the new key in place before the old one dies, unless it is already public.
- A rewrite of history waits for the owner's yes.

## Check your work
Run the scan again with `--history`. Current files are clean. Every hit in history has a rotation date next to it. Start the app from a fresh clone with only the environment set, to prove no secret is read from the code.

## Output format
1. Summary. So many real secrets, so many already public, anything urgent first.
2. Table of hits. Kind, file and line or commit, masked value, real or not, who can see it.
3. Rotation list. Key, provider, owner, done or open, date.
4. Changes to the code and to `.gitignore`.
5. The guard put in place, and what was not scanned.

## Related skills
`security-incident-response` when a leaked key was used. `dependency-audit` for the other half of the supply chain. `launch-security-checklist` before a repository or a site goes public. `website-security-audit` to see whether a `.env` or `.git` folder is readable from the web.

## Limits
Pattern matching misses secrets with no known shape and short passwords, and it flags some harmless strings. The script reads text files under one megabyte and skips dependencies and build output. A clean scan lowers the odds. It does not prove there is no secret.
