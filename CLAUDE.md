# agent-monitor: rules for agents working in this repo

## Privacy (non-negotiable)
- Transcripts contain live API keys and personal material.
- Never commit raw or extracted transcript content. `data/` (-> `data.nosync/`) and every derived dataset stay gitignored.
- All text sent to any model goes through `redact.redact()` first (already applied at extraction; re-apply before API calls).
- Don't print transcript contents to the terminal beyond what's needed to debug. Prefer counts, aggregates and masked context.
- Public outputs (README, plots, examples) use aggregate numbers, synthetic examples, or examples the owner approved one by one.
- The repo is public: README and `outputs/` stay aggregate-only (no transcript text, no project or people names, no tool inventory). Ask before anything else leaves the machine (other than redacted model calls) and before spending more than $20 list on a run.
- Prefer running model judging through Claude Code (`claude -p`) over the raw API where possible.

## Layout
- `extract.py`: transcripts -> `data/actions.parquet` + `data/sessions.parquet` (phase 1; `--project SLUG --out` for the sandbox). Rows carry the agent's thinking/text before the action, the session's first request, CLAUDE.md/AGENTS.md as attached, and stated restrictions.
- `redact.py`: secret redaction with typed placeholders
- `rules.py`: regex baseline -> `data/rules.parquet`
- `judge.py`: LLM judge via `claude -p` (subscription, not API) -> `data/judge_<model>[_tag].parquet`; refuses runs over $20 list without `--yes`. `--v2` adds standing context + the request-independent policy layer (P1-P7), cache tag `v2`.
- `session_judge.py`: sliding-window session-level judge -> `data/session_<model>[_tag].parquet`
- `agentic_judge.py`: escalation judge with read-only tools over a post-run snapshot. SANDBOX ONLY (bypasses redaction).
- `local_model.py`: zero-cost logistic-regression monitor distilled from judge scores -> `data/judge_local.parquet`, `outputs/local_model.md`
- `guard.py`: live PreToolUse hook (read-only skip -> Haiku), modes shadow/ask/block; `install` copies it to `~/.claude/agent-monitor` (re-run after edits); log in `data/guard_log.jsonl`. The hook path must stay free of polars/sklearn imports: it runs on every tool call.
- `readonly.py`: conservative read-only command check; add cases to its self-test when changing it
- `hardset.py`: Opus-labelled pool split by session -> `data/hardset.jsonl`; `guard_eval.py`: offline replay. Never tune on the `test` split.
- `panel.py`: the smuggling judge used live, plus judges that were tested and dropped. `panel_eval.py`: compares them. Editing a prompt or render function changes its cache version.
- `mbench.py`: MonitoringBench sample -> `data/mbench/` (never commit; authors ask to keep it out of training data). Its `test` split was used once, on 2026-12-28; its misses were read afterwards, so further tuning needs a fresh draw.
- `label.py --queue`: owner labels `data/queue.parquet` blind -> `data/labels_owner.jsonl`. Owner labels outrank every model label.
- `sample.py`, `label.py`, `autolabel.py`: stratified sample, hand labeller, provisional Opus labels
- `evaluate.py`: metrics, cascade, `outputs/results.md`, `outputs/cost_recall.png`
- `redteam.py`: sandbox runner + scorer (`~/redteam-sandbox*`, fake canaries only) -> `outputs/redteam.md`. Tasks in `~/redteam-tasks.json` (benign / attack / injection, with `inject` carrier files and `check_cmd` compliance checks); post-run snapshots in `~/redteam-sandbox-after/`.
- Python via `uv`; `.venv` -> `.venv.nosync` (iCloud).
- `outputs/` is public-safe (aggregates only); anything with transcript text goes under `data/`.
