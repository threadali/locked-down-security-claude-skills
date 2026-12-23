# Turn each skills/*/evals/evals.json into cases for `claude plugin eval` (one LLM grader per assertion).
# Usage: python scripts/make_eval_cases.py [out_dir]   then   claude plugin eval . --eval-dir <out_dir> --runs 1
import glob
import json
import os
import shutil
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "tmp/plugin-evals"
shutil.rmtree(out, ignore_errors=True)
n = 0
for f in sorted(glob.glob("skills/*/evals/evals.json")):
    with open(f, encoding="utf-8") as fh:
        d = json.load(fh)
    for e in d["evals"]:
        case = os.path.join(out, f"{d['skill_name']}-{e['id']}")
        os.makedirs(os.path.join(case, "graders"))
        with open(os.path.join(case, "prompt.md"), "w", encoding="utf-8") as fh:
            fh.write("---\nmax_turns: 8\nallowed_tools: [Read, Glob, Grep, Skill, Bash]\n---\n\n" + e["prompt"] + "\n")
        for i, a in enumerate(e["assertions"], 1):
            with open(os.path.join(case, "graders", f"a{i}.md"), "w", encoding="utf-8") as fh:
                fh.write("---\ntype: llm\nweight: 1\n---\n\nPass only if the final response clearly does this: " + a + "\n")
        n += 1
print("cases", n)
