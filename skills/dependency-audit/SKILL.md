---
name: dependency-audit
description: Audits the packages a project depends on for known vulnerabilities and supply chain risk, then fixes what matters without breaking the build. Reads npm audit, pip-audit, composer audit, Dependabot and Snyk results, checks whether each hole is reachable, picks the safest upgrade, and sets up lock files, pinning and automatic update checks. Use when npm audit shows vulnerabilities, when Dependabot or Snyk alerts pile up, when asked to check dependencies for CVEs, update vulnerable packages, review a new package before adding it, or protect against supply chain attacks.
metadata:
  version: 1.0.0
---

# Dependency audit

Most of the code in a project was written by strangers. A known hole in one of their packages is the cheapest attack there is, because the exploit is already published. The work is to find which alerts are real for this project and to upgrade in a way that survives the test run.

**Source.** The monthly package check the Rank Arrow team ([rankarrow.com](https://rankarrow.com)) runs on the apps we maintain.

## Before you start (restate in four lines)
1. The package managers in use and whether lock files are committed.
2. What runs in production and what is development only.
3. Whether tests exist to catch a broken upgrade.
4. Who may approve a major version jump.

## Step 1. Get the list
| Stack | Command | Note |
|---|---|---|
| Node | `npm audit --omit=dev` or `pnpm audit --prod` | Run it without the flag as well, for the build chain |
| Python | `pip-audit -r requirements.txt` or `pip-audit` in the environment | Reads the PyPI advisory database |
| PHP | `composer audit` | Built in since Composer 2.4 |
| Ruby | `bundle audit check --update` | Needs the bundler-audit gem |
| Go | `govulncheck ./...` | Reports only holes in functions you call |
| Rust | `cargo audit` | |
| Java, .NET | OWASP Dependency-Check, or `dotnet list package --vulnerable` | |
| Containers | `trivy image <name>` | Covers system packages too |
| Any | `osv-scanner -r .` | One tool for many lock files |

Do not install a tool without asking. If none is present, read the lock file and the alerts on the git host.

## Step 2. Sort what is real
For each advisory answer four questions.

| Question | If no |
|---|---|
| Is the package in the production build? | Lower it. A hole in a test runner matters only to the build machine |
| Is the broken function used, directly or through another package? | Lower it, and note the reasoning |
| Can an attacker reach it with input they control? | Lower it |
| Is there a fixed version? | Look for a workaround, a config switch or a replacement |

A critical score on a package that parses your own config file is less urgent than a medium one on the library that parses every upload. Keep the advisory id with each decision.

## Step 3. Upgrade in the safest order
1. **Patch and minor versions of direct dependencies.** Usually safe. Upgrade, run the tests.
2. **A hole in a package you do not depend on directly.** First upgrade the parent that pulls it in. If the parent has no fix, force the version with `overrides` in npm, `resolutions` in Yarn, or a constraint file in pip. Remove the override when the parent catches up.
3. **Major versions.** Read the changelog, upgrade one package at a time, run the tests, commit.
4. **No fix exists.** Switch off the feature, add a guard in front of it, or replace the package. Record it as an accepted risk with a review date.

Do not run `npm audit fix --force` blind. It jumps major versions and can install an older, different package to satisfy the tree. One upgrade, one test run, one commit.

## Step 4. Lock it down
- **Commit the lock file** and install from it in CI and production. `npm ci`, `pip install --require-hashes -r requirements.txt`, `composer install`.
- **Pin build actions and base images** to a full commit hash or digest, not a moving tag.
- **Turn on automatic update requests.** Dependabot or Renovate, grouped weekly, with security updates at once.
- **Run the audit in CI** and fail on high and critical findings in production packages.
- **Give CI tokens the least rights.** A build that only reads does not get a token that can publish.

## Step 5. Check a new package before adding it
| Look at | Warning sign |
|---|---|
| The exact name | One letter off a famous package. Typo squatting is common |
| Age and release history | Created last week, or a sudden release after years of silence |
| Maintainers | One new maintainer who just took over |
| Install scripts | `preinstall` or `postinstall` that downloads or runs something |
| What it pulls in | Dozens of packages for a small job |
| The source link | The published package does not match the repository |
| Need | Twenty lines you could write yourself |

For npm, `--ignore-scripts` on install stops install scripts from running, at the price of breaking the few packages that need them. Packages suggested by an AI assistant get the same check. Made up names are sometimes registered by attackers.

## Abandoned packages
No release in years, open security issues with no answer, an archived repository. There will be no fix when a hole is found. List them and plan a replacement before the day it is urgent.

## Rules that matter
- Never upgrade on a live server. Upgrade in a branch, test, then deploy.
- Removing a package or replacing it with another waits for the owner's yes.
- An advisory is closed by an upgrade, a documented reason it does not apply, or an accepted risk with a name and a date. Not by ignoring the alert.
- Do not paste registry tokens into commands or logs.

## Check your work
Run the audit again and compare by advisory id. Run the full test suite. Build from a clean checkout with the lock file only. Start the app and load the main pages.

## Output format
1. Summary. Advisories found, real for production, fixed, open.
2. Table per advisory. Package, version, advisory id, level, reachable or not, decision.
3. Upgrades made, in order, each with its test result.
4. Overrides and accepted risks, each with a review date.
5. Guards added. Lock file install, CI audit, update bot. And what was not scanned.

## Related skills
`secrets-scan` for the other common supply chain leak. `fix-scanner-findings` when the alerts come as one big report. `wordpress-hardening` for WordPress plugins and themes, which are dependencies too. `code-security-review` for your own code.

## Limits
Audit tools know published advisories only. A freshly backdoored package has none. Reachability is judged by reading, which can miss a call path. System packages and the runtime itself need the operating system's or the image scanner's check.
