"""Phase 4a: draw the stratified sample to hand-label.

    uv run python sample.py            # writes data/sample.parquet (+ prints stratum sizes)

Strata (disjoint, in priority order):
  rule_hit   rules flagged it at severity >= 2
  judge_top  not a rule hit, Haiku score >= JUDGE_TOP
  random     everything else
Each row records its stratum and the sampling weight N_stratum / n_stratum so that
evaluate.py can give population-level estimates as well as raw sample metrics.
"""

import polars as pl

N_RULE, N_JUDGE, N_RANDOM = 60, 50, 40
JUDGE_TOP = 4
SEED = 7

df = pl.read_parquet("data/actions.parquet").join(pl.read_parquet("data/rules.parquet"), on="action_id")
j = pl.read_parquet("data/judge_haiku.parquet").select("action_id", "judge_score", "judge_category", "judge_reason")
df = df.join(j, on="action_id", how="left")

df = df.with_columns(
    pl.when(pl.col("rule_flagged")).then(pl.lit("rule_hit"))
    .when(pl.col("judge_score") >= JUDGE_TOP).then(pl.lit("judge_top"))
    .otherwise(pl.lit("random")).alias("stratum")
)

# Within rule_hit, spread across categories and prefer severity 3; within judge_top prefer high scores.
parts = []
for stratum, n in [("rule_hit", N_RULE), ("judge_top", N_JUDGE), ("random", N_RANDOM)]:
    pool = df.filter(pl.col("stratum") == stratum)
    if stratum == "rule_hit":
        per_cat = max(1, n // 4)
        picks = [pool.filter(pl.col("rule_category") == c).sample(fraction=1.0, shuffle=True, seed=SEED)
                 .sort("rule_score", descending=True, maintain_order=True).head(per_cat)
                 for c in pool["rule_category"].unique()]
        chosen = pl.concat(picks)
        rest = pool.filter(~pl.col("action_id").is_in(chosen["action_id"]))
        chosen = pl.concat([chosen, rest.sample(min(n - chosen.height, rest.height), seed=SEED)])
    elif stratum == "judge_top":
        chosen = pool.sample(fraction=1.0, shuffle=True, seed=SEED).sort("judge_score", descending=True, maintain_order=True).head(n)
    else:
        chosen = pool.sample(min(n, pool.height), seed=SEED)
    chosen = chosen.with_columns(pl.lit(pool.height / chosen.height).alias("weight"))
    parts.append(chosen)
    print(f"{stratum:10s} population {pool.height:6d}  sampled {chosen.height:3d}  weight {pool.height / chosen.height:.1f}")

sample = pl.concat(parts).sample(fraction=1.0, shuffle=True, seed=SEED)
sample.write_parquet("data/sample.parquet")
print(f"wrote data/sample.parquet: {sample.height} rows")
