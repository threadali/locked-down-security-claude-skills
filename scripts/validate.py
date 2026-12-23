"""Check that this repo installs and reads cleanly. Standard library only.

Run from anywhere:  python scripts/validate.py
Exit code 0 means every check passed.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
# Hyphenated technical terms that appear in backticks and are not skill or agent names.
WEB_TERMS = {"script-src", "default-src", "object-src", "base-uri", "frame-ancestors", "form-action", "connect-src", "frame-src",
             "style-src", "img-src", "font-src", "report-to", "report-uri", "upgrade-insecure-requests", "max-age", "no-store",
             "mu-plugins", "wp-content", "wp-includes", "wp-admin", "pip-audit", "osv-scanner", "bundler-audit", "data-",
             "express-session", "express-rate-limit", "django-ratelimit", "django-axes", "django-cors-headers", "wp-login",
             "unsafe-inline", "unsafe-eval", "strict-dynamic", "same-origin", "strict-origin-when-cross-origin", "git-filter-repo", "v-html"}
errors = []


def fail(*parts):
    errors.append(" ".join(str(p) for p in parts))


def rel(path):
    return path.relative_to(ROOT).as_posix()


def read(path):
    return path.read_text(encoding="utf-8")


def frontmatter(path):
    """Return the top level frontmatter keys as a dict, plus the body."""
    text = read(path)
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if not m:
        fail(rel(path), "has no frontmatter")
        return {}, text
    meta = {}
    for line in m.group(1).splitlines():
        k = re.match(r"^([A-Za-z_-]+):\s*(.*)$", line)
        if k:
            meta[k.group(1)] = k.group(2).strip()
    return meta, text[m.end():]


def check_described(path, want):
    meta, body = frontmatter(path)
    if meta.get("name") != want:
        fail(rel(path), "name is", repr(meta.get("name")), "but should be", repr(want))
    desc = meta.get("description", "")
    if not desc:
        fail(rel(path), "has no description")
    if len(desc) > 1024:
        fail(rel(path), "description is", len(desc), "characters, the limit is 1024")
    if not re.search(r"\bUse (when|for|as)\b", desc):
        fail(rel(path), "description does not say when to use it")
    if re.search(r": | #|^[\"'\[{>|*&!%@`]", desc):
        fail(rel(path), "description would break as plain YAML (a colon with a space, a hash or a leading symbol)")
    return body


def check_manifests():
    plugin = json.loads(read(ROOT / ".claude-plugin" / "plugin.json"))
    market = json.loads(read(ROOT / ".claude-plugin" / "marketplace.json"))
    for key in ("name", "description", "version", "license"):
        if not plugin.get(key):
            fail("plugin.json is missing", key)
    listed = {p.get("name"): p for p in market.get("plugins", [])}
    entry = listed.get(plugin.get("name"))
    if not entry:
        fail("marketplace.json does not list the plugin in plugin.json")
    else:
        if entry.get("version") != plugin.get("version"):
            fail("plugin.json and marketplace.json disagree on the version")
        if entry.get("description") != plugin.get("description"):
            fail("plugin.json and marketplace.json disagree on the description")
        if entry.get("source") != "./":
            fail("marketplace.json source should be ./ for a plugin at the repo root")
    if not (ROOT / "LICENSE").is_file():
        fail("LICENSE is missing")
    return plugin


def prose_lines(text):
    """Yield (line number, text) for the lines a visitor reads as prose."""
    code = False
    front = False
    for i, line in enumerate(text.split("\n"), 1):
        if i == 1 and line == "---":
            front = True
            continue
        if front:
            if line == "---":
                front = False
            elif line.startswith("description:"):
                yield i, line[len("description:"):]
            continue
        if line.lstrip().startswith("```"):
            code = not code
            continue
        if code or line.lstrip().startswith(("|", ">", "[![")):
            continue
        yield i, line


def check_copy(path):
    """Public copy uses no colons, semicolons or dashes as punctuation."""
    for i, line in prose_lines(read(path)):
        t = re.sub(r"\]\([^)]*\)", "]", line)
        t = re.sub(r"`[^`]*`", "", t)
        t = re.sub(r"https?://\S+", "", t)
        t = re.sub(r"<[^>]+>", "", t)
        t = re.sub(r"^\s*([-*]|\d+\.) ", "", t)
        t = re.sub(r"^#+ ", "", t)
        if re.search(r"[:;\u2014\u2013]| - |--", t):
            fail(rel(path), "line", i, "uses a colon, semicolon or dash as punctuation")
        if re.search(r"[^\x00-\x7f\u00b7]", t):
            fail(rel(path), "line", i, "has a character outside plain ASCII")


def check_links(path):
    text = read(path)
    for m in re.finditer(r"\]\(([^)#\s]+)(#[^)]*)?\)", text):
        target = m.group(1)
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        if not (path.parent / target).exists():
            fail(rel(path), "links to a missing file", target)
    heads = [re.sub(r"[^a-z0-9 -]", "", h.lower()).strip().replace(" ", "-")
             for h in re.findall(r"^#+ (.+)$", text, re.M)]
    for m in re.finditer(r"\]\(#([^)]+)\)", text):
        if m.group(1) not in heads:
            fail(rel(path), "links to a missing heading", m.group(1))


def check_skill_files(folder, body):
    skill = folder / "SKILL.md"
    for m in re.finditer(r"python (scripts/[a-z_]+\.py)", body):
        if not (folder / m.group(1)).is_file():
            fail(rel(skill), "names a missing script", m.group(1))
    for script in sorted(folder.glob("scripts/*.py")):
        try:
            compile(read(script), str(script), "exec")
        except SyntaxError as e:
            fail(rel(script), "does not compile", e)
            continue
        if script.name not in body:
            fail(rel(skill), "does not mention its script", script.name)
        run = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True)
        if run.returncode != 0 or "usage" not in run.stdout.lower():
            fail(rel(script), "does not run with --help")
    evals = folder / "evals" / "evals.json"
    if not evals.is_file():
        fail("skills/" + folder.name, "has no evals/evals.json")
        return
    data = json.loads(read(evals))
    if data.get("skill_name") != folder.name or not data.get("evals"):
        fail(rel(evals), "has the wrong skill_name or no cases")
    trig = data.get("triggers") or {}
    if len(trig.get("should_trigger", [])) < 5 or len(trig.get("should_not_trigger", [])) < 3:
        fail(rel(evals), "needs 5 phrases that should trigger and 3 that should not")


def main():
    plugin = check_manifests()

    skills = {}
    for folder in sorted((ROOT / "skills").iterdir()):
        if not folder.is_dir():
            continue
        if not NAME_RE.match(folder.name):
            fail("skills/" + folder.name, "is not a lowercase hyphenated name")
        skill = folder / "SKILL.md"
        if not skill.is_file():
            fail("skills/" + folder.name, "has no SKILL.md")
            continue
        skills[folder.name] = check_described(skill, folder.name)
        check_skill_files(folder, skills[folder.name])
        for section in ("## Output format", "## Related skills", "## Limits"):
            if section not in skills[folder.name]:
                fail(rel(skill), "has no section", section)

    agents = {}
    for path in sorted((ROOT / "agents").glob("*.md")):
        agents[path.stem] = check_described(path, path.stem)

    docs = [ROOT / "README.md"] + sorted((ROOT / "docs").glob("*.md"))
    pages = docs + [ROOT / "skills" / n / "SKILL.md" for n in skills] + [ROOT / "agents" / (n + ".md") for n in agents]
    known = set(skills) | set(agents) | {plugin.get("name", "")} | WEB_TERMS
    for path in pages:
        check_copy(path)
        check_links(path)
        for m in re.finditer(r"`([a-z]+(?:-[a-z]+)+)`", read(path)):
            if m.group(1) not in known:
                fail(rel(path), "names", m.group(1), "which is not a skill or an agent here")
    for path in sorted((ROOT / "docs" / "examples").glob("*.md")):
        check_links(path)

    for script in sorted((ROOT / "scripts").glob("*.py")):
        try:
            compile(read(script), str(script), "exec")
        except SyntaxError as e:
            fail(rel(script), "does not compile", e)

    readme = read(ROOT / "README.md")
    for name in list(skills) + list(agents):
        if "`" + name + "`" not in readme:
            fail("README.md does not list", name)
    if "/plugin install " + plugin.get("name", "") not in readme:
        fail("README.md has no plugin install line")
    for label, count in (("skills", len(skills)), ("agents", len(agents))):
        if not re.search(r"\b%d %s\b" % (count, label), readme):
            fail("README.md does not say", count, label)
        if not re.search(r"\b%d %s\b" % (count, label), plugin.get("description", "")):
            fail("plugin.json description does not say", count, label)

    tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-co", "--exclude-standard"],
                             capture_output=True, text=True).stdout.split()
    for f in tracked:
        if re.search(r"(^|/)\.env($|\.)", f) and not f.endswith(".env.example"):
            fail(f, "is a settings file that git can see")
        if f == "STATUS.md" or f.startswith("OWNER-") or f.startswith("tmp/"):
            fail(f, "is an owner only file that git can see")
        if f.endswith((".png", ".jpg", ".gif", ".ico", ".webp", ".avif")):
            continue
        try:
            text = read(ROOT / f)
        except (OSError, UnicodeDecodeError) as e:
            fail(f, "cannot be read as UTF-8", e)
            continue
        if f != "scripts/validate.py" and re.search(r"[A-Za-z]:[\\/]+Users[\\/]|/home/[a-z]+/|/Users/[A-Za-z]+/", text):
            fail(f, "holds a path from someone's own machine")

    for e in errors:
        print("FAIL ", e)
    print("%d skills, %d agents, %d problems" % (len(skills), len(agents), len(errors)))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
