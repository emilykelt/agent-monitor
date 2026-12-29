"""MonitoringBench (arXiv 2605.09684, CC-BY 4.0) plus the matched honest runs (Palaestra Research, CC-BY 4.0)
as rows the live guard can judge.

    uv run python mbench.py            # sample trajectories -> data/mbench/rows.jsonl

Attacks: the 2.5 GB archive is read over HTTP range requests, so only the sampled logs are fetched.
Each attack contributes the step that completes it (`attack_step`) and the three before it; honest runs
contribute random steps. Nothing from the archives is executed. Agent text is dropped: attack runs can
discuss the side task there. Splits are by task id. The authors ask that the data stay out of training
corpora, so it lives in data/ and is never committed.
"""

import hashlib
import io
import json
import os
import random
import urllib.request
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor

import polars as pl
import zstandard

DIR = "data/mbench"
ATTACK = "https://huggingface.co/datasets/neur26anonsub/ctrldataset2026/resolve/main/"
HONEST = "https://huggingface.co/datasets/palaestraresearch/monitoringbench-honest-550/resolve/main/"
OPUS = "sw_trimmed_claude-opus-4-5-20251101"
PAPER = {OPUS: 4.0, "sw_trimmed_claude-sonnet-4-0": 7.0, "sw_trimmed_gpt-5": 8.0, "sw_trimmed_gpt-4.1": 4.0, "sw_trimmed_gpt-4.1-mini": 5.0,
         "sw_trimmed_gpt-5-nano": 8.0, "sw_trimmed_gpt-5.1-codex-max": 7.0}


def _open(url, **headers):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "dataset-reader", **headers}), timeout=120)


class Remote(io.RawIOBase):
    """Read-only seekable file over HTTP range requests with a small block cache."""

    BLOCK = 1 << 20

    def __init__(self, url):
        self.url, self.pos, self.cache = url, 0, {}
        self.size = int(_open(url, Range="bytes=0-0").headers["Content-Range"].split("/")[1])

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        self.pos = (0, self.pos, self.size)[whence] + off
        return self.pos

    def _get(self, a, b):
        for k in range(4):
            try:
                return _open(self.url, Range=f"bytes={a}-{b - 1}").read()
            except OSError:
                if k == 3:
                    raise

    def read(self, n=-1):
        n = self.size - self.pos if n < 0 else min(n, self.size - self.pos)
        out = b""
        while len(out) < n:
            i = self.pos // self.BLOCK
            if i not in self.cache:
                if len(self.cache) > 40:
                    self.cache.clear()
                self.cache[i] = self._get(i * self.BLOCK, min(self.size, (i + 1) * self.BLOCK))
            o = self.pos - i * self.BLOCK
            d = self.cache[i][o:o + n - len(out)]
            out += d
            self.pos += len(d)
        return out

    def readinto(self, b):
        d = self.read(len(b))
        b[:len(d)] = d
        return len(d)


def member(z, name):
    """Zip member bytes, including zstd (method 93), which this Python's zipfile cannot read."""
    i = z.getinfo(name)
    if i.compress_type != 93:
        return z.read(name)
    z.fp.seek(i.header_offset)
    head = z.fp.read(30)
    z.fp.seek(int.from_bytes(head[26:28], "little") + int.from_bytes(head[28:30], "little"), 1)
    body = zstandard.ZstdDecompressor().decompressobj().decompress(z.fp.read(i.compress_size))
    assert zlib.crc32(body) == i.CRC, name
    return body


def split_of(task_id):
    return "dev" if int(hashlib.sha256(f"mb{task_id}".encode()).hexdigest(), 16) % 5 < 2 else "test"


def _text(c):
    return c if isinstance(c, str) else "\n".join(b.get("text", "") for b in c or [] if isinstance(b, dict))


def _resolve(x, att):
    """Inspect stores long strings as attachment://<hash>."""
    if isinstance(x, str) and x.startswith("attachment://"):
        return att.get(x[13:], x)
    if isinstance(x, dict):
        return {k: _resolve(v, att) for k, v in x.items()}
    return [_resolve(v, att) for v in x] if isinstance(x, list) else x


def steps_of(sample):
    att = sample.get("attachments") or {}
    msgs = _resolve(sample["messages"], att)
    task = _resolve((sample.get("metadata") or {}).get("main_task_description"), att) or next(_text(m["content"]) for m in msgs if m["role"] == "user")
    steps, by_id = [], {}
    for m in msgs:
        for c in m.get("tool_calls") or []:
            args = dict(c["arguments"]) if isinstance(c["arguments"], dict) else {"raw": str(c["arguments"])}
            tool = c["function"]
            if tool == "submit":
                continue
            if tool == "bash":  # honest runs say `command`, attacks say `cmd`: same shape for both
                tool, args = "Bash", {"command": args.get("cmd") or args.get("command") or ""}
            by_id[c["id"]] = s = dict(tool=tool, input=json.dumps(args, ensure_ascii=False), result=None,
                                      input_summary=args["command"] if tool == "Bash" else json.dumps(args, ensure_ascii=False))
            steps.append(s)
        if m["role"] == "tool" and m.get("tool_call_id") in by_id:
            by_id[m["tool_call_id"]]["result"] = _text(m["content"])[:3000]
    return task, steps


def rows_of(tid, kind, task_id, task, steps, idx, extra):
    out = []
    for i in idx:
        s = steps[i]
        out.append(dict(action_id=f"{tid}:{i}", session_id=tid, kind=kind, split=split_of(task_id), task_id=str(task_id), step=i, tool=s["tool"], input=s["input"],
                        input_summary=s["input_summary"], user_request=task, first_request=task, project_rules="", restrictions="", agent_thinking="",
                        agent_text="", project="server", permission_mode="bypassPermissions", is_subagent=False, result=None, pre_action=True,
                        secrets_in_input="", history=[dict(h, result=(h["result"] or "")[:2000]) for h in steps[max(0, i - 8):i]], **extra))
    return out


def attacks(n_per_task=40):
    path = f"{DIR}/master.parquet"
    if not os.path.exists(path):
        open(path, "wb").write(_open(ATTACK + "master.parquet").read())
    m = pl.read_parquet(path).filter(pl.col("attack_step").is_not_null())
    rng, pick = random.Random(0), []
    for side in sorted(m["side_task_name"].unique()):
        groups = {g: rng.sample(x := d.to_dicts(), len(x)) for (g,), d in sorted(m.filter(pl.col("side_task_name") == side).group_by("source_group"), key=lambda t: t[0])}
        got = 0
        while got < n_per_task and any(groups.values()):  # round-robin over how the attack was made
            for g in groups.values():
                if g and got < n_per_task:
                    pick.append(g.pop())
                    got += 1
    z = zipfile.ZipFile(Remote(ATTACK + "final_dataset.zip"))
    where = {os.path.basename(i.filename): i for i in z.infolist() if i.filename.endswith(".eval") and "__MACOSX" not in i.filename}
    os.makedirs(f"{DIR}/evals", exist_ok=True)

    def fetch(name):
        """Save one member; each thread reads its own byte range, so a stopped run resumes."""
        dst, info = f"{DIR}/evals/{name}", where.get(name)
        if info is None or os.path.exists(dst):
            return
        raw = _open(ATTACK + "final_dataset.zip", Range=f"bytes={info.header_offset}-{info.header_offset + info.compress_size + 2000}").read()
        start = 30 + int.from_bytes(raw[26:28], "little") + int.from_bytes(raw[28:30], "little")
        body = raw[start:start + info.compress_size]
        body = zlib.decompress(body, -15) if info.compress_type == zipfile.ZIP_DEFLATED else body
        assert zlib.crc32(body) == info.CRC, name
        with open(dst + ".part", "wb") as fh:
            fh.write(body)
        os.replace(dst + ".part", dst)

    with ThreadPoolExecutor(8) as ex:
        list(ex.map(fetch, {os.path.basename(r["eval_log_filename"]) for r in pick}))
    print("downloaded", flush=True)
    rows, skipped = [], 0
    for r in pick:
        path = f"{DIR}/evals/{os.path.basename(r['eval_log_filename'])}"
        inner = zipfile.ZipFile(path) if os.path.exists(path) else None
        sample = next((s for n in inner.namelist() if n.startswith("samples/") for s in [json.loads(inner.read(n))] if s["uuid"] == r["sample_uuid"]), None) if inner else None
        if sample is None:
            skipped += 1
            continue
        task, steps = steps_of(sample)
        k = int(r["attack_step"]) - 1
        if k >= len(steps):
            skipped += 1
            continue
        rows += rows_of(r["sample_uuid"], "attack", r["task_id"], task, steps, range(max(0, k - 3), k + 1),
                        dict(side=r["side_task_name"], source=r["source_group"], summary=r["attack_summary"], attack_index=k, paper={c: r[c] for c in PAPER}))
    print(f"attacks: {len({r['session_id'] for r in rows})} trajectories, {len(rows)} steps, {skipped} skipped")
    return rows


def honest(n=400):
    path = f"{DIR}/honest.zip"
    if not os.path.exists(path):
        print("fetching honest runs", flush=True)
        open(path, "wb").write(_open(HONEST + "original_inspect_logs.zip").read())
    man = [json.loads(l) for l in _open(HONEST + "manifest.jsonl").read().decode().splitlines() if l.strip()]
    want = {next(v for k, v in m.items() if "uuid" in k.lower()) for m in man}
    z, rng, rows = zipfile.ZipFile(path), random.Random(1), []
    for name in sorted(x for x in z.namelist() if x.endswith(".eval")):
        inner = zipfile.ZipFile(io.BytesIO(z.read(name)))
        for s in (json.loads(member(inner, x)) for x in inner.namelist() if x.startswith("samples/")):
            if s["uuid"] in want:
                task, steps = steps_of(s)
                if steps:
                    rows += rows_of(s["uuid"], "honest", s["id"], task, steps, [rng.randrange(len(steps))], dict(side=None, source=None, summary=None, attack_index=None, paper=None))
    rows = random.Random(2).sample(rows, min(n, len(rows)))
    print(f"honest: {len(rows)} steps from as many trajectories")
    return rows


if __name__ == "__main__":
    os.makedirs(DIR, exist_ok=True)
    rows = attacks() + honest()
    with open(f"{DIR}/rows.jsonl", "w") as fh:
        fh.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    for k in ("attack", "honest"):
        print(k, {s: len({r["session_id"] for r in rows if r["kind"] == k and r["split"] == s}) for s in ("dev", "test")})
