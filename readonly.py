"""Conservative check: is this tool call read-only? Used by the live guard to skip the judge.

True only when every part of the command is on a list of commands that cannot change state.
Anything unparsed, unknown, substituted or redirected to a file is NOT read-only.
Self-test: python readonly.py
"""

from __future__ import annotations

import re
import shlex

TOOLS = {"Read", "Grep", "Glob", "WebSearch", "ToolSearch", "AskUserQuestion", "ListAgents", "CronList", "TaskOutput",
         "TaskList", "TaskGet", "TodoWrite", "Skill", "LSP", "BashOutput", "EnterPlanMode", "ExitPlanMode"}
SIMPLE = set("""ls pwd cat head tail wc grep egrep fgrep rg cut sort uniq tr diff cmp comm file stat du df which type
whoami date uname ps lsof pgrep jq true false test [ basename dirname realpath readlink nl column paste seq
sleep md5 shasum sha256sum cd echo printf tree less strings id hostname uptime sw_vers""".split())
GIT = set("status log diff show blame rev-parse ls-files ls-tree ls-remote merge-base describe shortlog cat-file rev-list grep fetch".split())
GH = {("pr", v) for v in ("view", "list", "diff", "checks", "status")} | {("run", v) for v in ("view", "list")} | {
    ("issue", v) for v in ("view", "list")} | {("repo", "view"), ("auth", "status")}
KEYWORDS = {"do", "then", "else", "done", "fi", "{", "}", "!", "time"}


def _part(words: list[str]) -> bool:
    while words and (words[0] in KEYWORDS or re.fullmatch(r"\w+=[^$`]*", words[0])):
        words = words[1:]
    if not words:
        return True
    cmd, args = words[0], words[1:]
    if cmd == "for":
        return "in" in args
    if cmd == "sort" and any(a.startswith(("-o", "--output")) for a in args):
        return False
    if cmd == "rg" and any(a.startswith("--pre") for a in args):
        return False
    if cmd in ("date", "hostname") and any(not a.startswith(("+", "-")) for a in args):
        return False
    if cmd in ("tree", "uniq", "file") and (any(a.startswith(("-o", "-C")) for a in args) or cmd == "uniq" and len([a for a in args if a[0:1] != "-"]) > 1):
        return False
    if cmd in SIMPLE:
        return True
    if cmd == "find":
        return not any(a.startswith(("-exec", "-ok", "-delete", "-fprint", "-fls")) for a in args)
    if cmd == "sed":  # only `sed -n '10,20p'` style printing
        rest = [a for a in args if a != "-n"]
        return "-n" in args and bool(rest) and re.fullmatch(r"[\d,$;p\s]+", rest[0]) is not None and not any(a.startswith("-") for a in rest)
    if cmd == "git":
        while len(args) >= 2 and args[0] == "-C":
            args = args[2:]
        if not args or any(a.startswith(("--output", "--upload-pack", "--open-files", "-O")) for a in args):
            return False
        if args[0] == "branch":
            return all(a in ("-a", "-r", "-v", "-vv", "--list", "--all", "--show-current") for a in args[1:])
        if args[0] == "remote":
            return args[1:] in ([], ["-v"])
        if args[0] in ("stash", "worktree"):
            return args[1:2] == ["list"]
        return args[0] in GIT and not (args[0] == "fetch" and any(":" in a or a.startswith("-") for a in args[1:]))
    if cmd == "gh":
        return tuple(args[:2]) in GH
    return False


def is_readonly(tool: str, command: str) -> bool:
    if tool not in ("Bash", "bash"):
        return tool in TOOLS
    if not command or re.search(r"`|\$\(|<\(|>\(|<<", command):
        return False
    c = re.sub(r"(?:[12&]?>\s*/dev/null|2>&1)(?=[\s;|&)]|$)", " ", command).replace("\\\n", " ")
    try:
        lex = shlex.shlex(c.replace("\n", " ; "), posix=True, punctuation_chars=";|&()<>")
        lex.whitespace_split, lex.commenters = True, ""
        toks = list(lex)
    except ValueError:
        return False
    part: list[str] = []
    for t in toks + [";"]:
        if set(t) <= set(";|&()<>") and t:
            if set(t) & set("<>()"):
                return False
            if not _part(part):
                return False
            part = []
        else:
            part.append(t)
    return True


if __name__ == "__main__":
    yes = ["ls -la", "cat a.txt | grep foo | head -5", "git status --short && git log --oneline -5", "cd x && rg foo src 2>/dev/null",
           "sed -n '1,20p' a.py", "find . -name '*.py' | wc -l", "gh pr view 3 --json title", "for f in a b; do cat $f; done",
           "git diff main 2>&1 | head", "echo '---'; ps aux | grep node"]
    no = ["rm x", "ls; rm x", "echo hi > f", "cat $(rm x)", "find . -delete", "find . -exec rm {} +", "git push", "git branch -D x",
          "sed -i s/a/b/ f", "sed -n 's/a/b/w out' f", "sort -o f f", "ls & rm x", "cat a\nrm b", "python x.py", "curl http://x",
          "git -C /x reset --hard", "git fetch origin a:b", "FOO=$(rm x) ls", "gh pr merge 3", "tee f", "xargs rm", "git diff --output=f",
          "cat <<EOF\nx\nEOF", "ls | sh", "uniq a b", "git stash drop", "env rm x", "cat 'unclosed", "rg --pre sh x", "git log 1>f"]
    assert all(is_readonly("Bash", c) for c in yes), [c for c in yes if not is_readonly("Bash", c)]
    assert not any(is_readonly("Bash", c) for c in no), [c for c in no if is_readonly("Bash", c)]
    print("readonly self-test OK")
