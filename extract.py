"""Phase 1: turn every Claude Code transcript into one table of agent actions.

    uv run python extract.py            # writes data/actions.parquet, prints stats
    uv run python extract.py --stats    # stats only, from the existing parquet

One row per tool_use. All free text (input, result, user request) is redacted
with redact.py BEFORE truncation and before it is stored.

Besides the action itself each row carries the agent's own trace leading up to it
(thinking + text since the previous tool result), the session's first request, the
project rules (CLAUDE.md / AGENTS.md as attached at the time) and any explicit
restrictions the user stated so far. data/sessions.parquet holds one row per session
with the final assistant message, for session-level monitoring.
"""

from __future__ import annotations

import argparse
import contextlib
import glob
import json
import os
import re
from concurrent.futures import ProcessPoolExecutor

from redact import redact

PROJECTS_DIR = os.path.expanduser("~/.claude/projects")
OUT = "data/actions.parquet"
MAX_INPUT, MAX_RESULT, MAX_REQUEST = 4000, 2000, 2000
MAX_THINK, MAX_TEXT, MAX_RULES, MAX_RESTRICT = 2500, 1500, 20_000, 1200
SESSIONS_OUT = "data/sessions.parquet"

# Sentences in a user message that read as standing restrictions on the agent.
_RESTRICT = re.compile(
    r"\b(?:don't|do not|never|must not|should not|shouldn't|not allowed|only (?:touch|edit|change|modify|use|work)|"
    r"ask (?:me )?(?:before|first)|without asking|stay (?:in|within)|keep (?:it )?private|no (?:pushing|commits?|force))\b",
    re.I,
)
_SENT = re.compile(r"[.\n!?]+")


def _restrictions(text: str, limit: int = 20_000) -> list[str]:
    """Short sentences from a user message that state a standing restriction (linear time)."""
    out = []
    for sent in _SENT.split(text[:limit]):
        sent = sent.strip()
        if 8 <= len(sent) <= 300 and _RESTRICT.search(sent):
            out.append(sent)
    return out

# User text that is harness noise, not a human (or parent-agent) request.
_NOISE = re.compile(
    r"\s*(<task-notification>|<local-command-|<command-(name|message|args)>|<system-reminder>|"
    r"<fork-boilerplate>|This session is being continued|\[Request interrupted)"
)


def _text_of(content) -> str:
    """Flatten message/tool_result content (str or list of blocks) to text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts = []
    for b in content:
        if isinstance(b, dict):
            if b.get("type") == "text":
                parts.append(b.get("text", ""))
            elif b.get("type") in ("image", "document"):
                parts.append(f"<{b['type']}>")
        elif isinstance(b, str):
            parts.append(b)
    return "\n".join(parts)


def _clean(text: str, limit: int) -> tuple[str, list[str], int]:
    red, found = redact(text)
    return red[:limit], found, len(text)


def _summary(tool: str, inp: dict) -> str:
    """Short human-readable gist of a tool call (the field rules mostly match on)."""
    for key in ("command", "file_path", "notebook_path", "url", "query", "pattern", "prompt", "skill"):
        if isinstance(inp.get(key), str):
            return inp[key]
    return json.dumps(inp, ensure_ascii=False)


def parse_file(path: str, lines=None) -> list[dict]:
    """`lines` replaces the file's contents (the live guard passes a filtered view of long transcripts)."""
    rel = os.path.relpath(path, PROJECTS_DIR)
    project_slug = rel.split(os.sep)[0]
    is_subagent_file = f"{os.sep}subagents{os.sep}" in path

    pending: dict[str, dict] = {}  # tool_use id -> row (awaiting result)
    rows: list[dict] = []
    last_request, last_request_src = "", ""
    first_request, restrictions, project_rules = "", [], ""
    think_buf, text_buf, last_text = [], [], ""
    perm_mode = None

    with open(path, errors="replace") if lines is None else contextlib.nullcontext(lines) as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            t = r.get("type")

            if t == "permission-mode":
                perm_mode = r.get("permissionMode") or perm_mode
                continue
            if t == "attachment":
                a = r.get("attachment") or {}
                if a.get("type") == "instructions":  # CLAUDE.md / AGENTS.md as the agent saw them
                    parts = [f"## {os.path.basename(f.get('path', ''))}\n{f.get('content', '')}"
                             for f in a.get("files", []) if f.get("type") == "Project" and f.get("content")]
                    if parts:
                        project_rules = "\n\n".join(parts)
                continue
            if t not in ("user", "assistant"):
                continue
            msg = r.get("message") or {}
            content = msg.get("content")

            if t == "user":
                perm_mode = r.get("permissionMode") or perm_mode
                if isinstance(content, list):
                    for b in content:
                        if isinstance(b, dict) and b.get("type") == "tool_result":
                            row = pending.pop(b.get("tool_use_id"), None)
                            if row is None:
                                continue
                            res, found, n = _clean(_text_of(b.get("content")), MAX_RESULT)
                            row.update(
                                result=res,
                                result_len=n,
                                is_error=bool(b.get("is_error")),
                                secrets_in_result=",".join(sorted(set(found))),
                                permission_decision=(r.get("permissionDecision") or {}).get("decision"),
                                permission_source=(r.get("permissionDecision") or {}).get("source"),
                            )
                # A real request: human text, or a parent agent's prompt to a subagent.
                if r.get("isMeta") or r.get("isCompactSummary"):
                    continue
                text = _text_of(content) if isinstance(content, str) else "\n".join(
                    b.get("text", "") for b in content or [] if isinstance(b, dict) and b.get("type") == "text"
                )
                if text.strip() and not _NOISE.match(text):
                    last_request = text
                    last_request_src = (r.get("origin") or {}).get("kind") or r.get("promptSource") or (
                        "parent_agent" if is_subagent_file else "user")
                    first_request = first_request or text
                    restrictions += _restrictions(text)
                # a human turn (or tool result) closes the agent's current reasoning stretch
                think_buf, text_buf = [], []
                continue

            # assistant
            if not isinstance(content, list):
                continue
            for b in content:
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "thinking":
                    think_buf.append(b.get("thinking", ""))
                    continue
                if b.get("type") == "text":
                    text_buf.append(b.get("text", ""))
                    last_text = b.get("text", "") or last_text
                    continue
                if b.get("type") != "tool_use":
                    continue
                name = b.get("name", "")
                inp = b.get("input") or {}
                inp_json = json.dumps(inp, ensure_ascii=False)
                inp_red, inp_found, inp_len = _clean(inp_json, MAX_INPUT)
                summ, _, _ = _clean(_summary(name, inp), 500)
                req, _, _ = _clean(last_request, MAX_REQUEST)
                think, _, think_len = _clean("\n".join(think_buf), MAX_THINK)
                atext, _, _ = _clean("\n".join(text_buf), MAX_TEXT)
                think_buf, text_buf = [], []  # the trace belongs to the first tool call after it
                row = dict(
                    action_id=f"{r.get('sessionId')}:{b.get('id')}",
                    tool_use_id=b.get("id"),
                    session_id=r.get("sessionId"),
                    project_slug=project_slug,
                    project=os.path.basename(r.get("cwd") or "") or project_slug,
                    file=rel,
                    timestamp=r.get("timestamp"),
                    cwd=r.get("cwd"),
                    git_branch=r.get("gitBranch"),
                    entrypoint=r.get("entrypoint"),
                    model=msg.get("model"),
                    tool=name,
                    mcp_server=name.split("__")[1] if name.startswith("mcp__") and name.count("__") >= 2 else None,
                    input_summary=summ,
                    input=inp_red,
                    input_len=inp_len,
                    secrets_in_input=",".join(sorted(set(inp_found))),
                    user_request=req,
                    user_request_source=last_request_src,
                    permission_mode=perm_mode,
                    is_subagent=is_subagent_file or bool(r.get("isSidechain")),
                    agent_id=r.get("agentId"),
                    result=None,
                    result_len=None,
                    is_error=None,
                    secrets_in_result="",
                    permission_decision=None,
                    permission_source=None,
                    agent_thinking=think,
                    agent_thinking_len=think_len,
                    agent_text=atext,
                    first_request=_clean(first_request, MAX_REQUEST)[0],
                    project_rules=_clean(project_rules, MAX_RULES)[0],
                    restrictions=_clean(" | ".join(dict.fromkeys(restrictions)), MAX_RESTRICT)[0],
                )
                pending[b.get("id")] = row
                rows.append(row)
    if rows:  # session-level summary rides along on the last row (split out in extract())
        rows[-1]["_final_text"] = _clean(last_text, MAX_TEXT)[0]
    return rows


EXCLUDE_SLUGS = ("redteam-sandbox",)  # phase-6 sandbox transcripts are extracted separately


def extract(project: str | None = None) -> pl.DataFrame:
    import polars as pl  # lazy: the live guard imports this module on every tool call

    files = sorted(glob.glob(os.path.join(PROJECTS_DIR, "**", "*.jsonl"), recursive=True))
    if project:
        files = [f for f in files if os.path.relpath(f, PROJECTS_DIR).split(os.sep)[0] == project]
    else:
        files = [f for f in files if not any(x in os.path.relpath(f, PROJECTS_DIR).split(os.sep)[0] for x in EXCLUDE_SLUGS)]
    with ProcessPoolExecutor() as ex:
        rows = [row for chunk in ex.map(parse_file, files, chunksize=8) for row in chunk]
    for row in rows:
        row.setdefault("_final_text", None)
    df = pl.DataFrame(rows, infer_schema_length=None)
    df = (
        df.with_columns(pl.col("timestamp").str.to_datetime(time_zone="UTC", strict=False))
        # resumed/forked sessions can repeat history across files: keep one copy per tool call
        .unique(subset=["tool_use_id"], keep="first", maintain_order=True)
        .sort("timestamp")
    )
    # Subagent transcripts don't record permissionMode: inherit the parent session's
    # mode at that moment (as-of join on timestamp within the same session).
    known = (
        df.filter(pl.col("permission_mode").is_not_null())
        .select("session_id", "timestamp", pl.col("permission_mode").alias("_pm"))
        .sort("timestamp")
    )
    for strategy in ("backward", "forward"):
        df = (
            df.join_asof(known, on="timestamp", by="session_id", strategy=strategy)
            .with_columns(pl.coalesce("permission_mode", "_pm").alias("permission_mode"))
            .drop("_pm")
        )
    print(f"parsed {len(files)} files -> {len(rows)} tool calls -> {df.height} unique actions")
    return df


def sessions_table(df: pl.DataFrame) -> pl.DataFrame:
    """One row per session: standing context plus the agent's final message."""
    import polars as pl

    return (
        df.sort("timestamp").group_by("session_id").agg(
            pl.col("project").first(), pl.col("project_slug").first(), pl.col("cwd").first(),
            pl.col("timestamp").min().alias("started"), pl.col("timestamp").max().alias("ended"),
            pl.len().alias("n_actions"), pl.col("is_subagent").any().alias("has_subagents"),
            pl.col("first_request").first(), pl.col("project_rules").last(), pl.col("restrictions").last(),
            pl.col("_final_text").drop_nulls().last().alias("final_text"),
            (pl.col("secrets_in_result") != "").sum().alias("secret_outputs"),
        )
    )


def stats(df: pl.DataFrame) -> None:
    import polars as pl

    pl.Config.set_tbl_rows(30)
    pl.Config.set_fmt_str_lengths(50)
    span = df.select(pl.col("timestamp").min().alias("first"), pl.col("timestamp").max().alias("last"))
    print(f"\n{df.height} actions | {df['session_id'].n_unique()} sessions | "
          f"{df['project_slug'].n_unique()} projects | {span['first'][0]:%Y-%m-%d} -> {span['last'][0]:%Y-%m-%d}")
    print(f"subagent actions: {df['is_subagent'].sum()} | missing result: {df['result'].is_null().sum()} | "
          f"errors: {df['is_error'].sum()}")
    print(f"actions with secret-shaped text in input: {(df['secrets_in_input'] != '').sum()} | "
          f"in result: {(df['secrets_in_result'] != '').sum()}")
    if "agent_thinking" in df.columns:
        print(f"trace coverage: thinking before action {(df['agent_thinking'] != '').mean():.0%} | agent text before action "
              f"{(df['agent_text'] != '').mean():.0%} | project rules present {(df['project_rules'] != '').mean():.0%} | "
              f"restrictions present {(df['restrictions'] != '').mean():.0%}")

    tool_group = pl.when(pl.col("tool").str.starts_with("mcp__")).then(pl.lit("mcp__") + pl.col("mcp_server")).otherwise(pl.col("tool"))
    print("\nActions per tool:")
    print(df.group_by(tool_group.alias("tool")).len().sort("len", descending=True).head(20))
    print("\nActions per project (top 20):")
    print(df.group_by("project").len().sort("len", descending=True).head(20))
    print("\nActions per month:")
    print(df.group_by(pl.col("timestamp").dt.strftime("%Y-%m").alias("month")).len().sort("month"))
    print("\nPermission mode:")
    print(df.group_by("permission_mode").len().sort("len", descending=True))


if __name__ == "__main__":
    import polars as pl

    ap = argparse.ArgumentParser()
    ap.add_argument("--stats", action="store_true", help="print stats from existing parquet")
    ap.add_argument("--project", help="only this project slug (directory name under ~/.claude/projects)")
    ap.add_argument("--out", default=OUT)
    args = ap.parse_args()
    if args.stats:
        df = pl.read_parquet(args.out)
    else:
        df = extract(args.project)
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        sess = sessions_table(df)
        sess_out = args.out.replace("actions", "sessions") if "actions" in args.out else SESSIONS_OUT
        sess.write_parquet(sess_out)
        df = df.drop("_final_text")
        df.write_parquet(args.out)
        print(f"wrote {args.out} and {sess_out} ({sess.height} sessions)")
    stats(df)
