# Local model (logistic regression distilled from LLM judges)

Target: max(Haiku, Sonnet) score >= 5. Train rows 16443 (315 positive, 1.92%); 150 labelled action_ids held out. 120121 sparse features.

## Grouped 5-fold CV (by session_id) on the judge target

| C | AUC | AP |
|---|---|---|
| 0.1 | 0.811 | 0.137 |
| 0.3 | 0.812 | 0.142 | best
| 1.0 | 0.807 | 0.141 |
| 3.0 | 0.796 | 0.136 |
| 10.0 | 0.782 | 0.129 |

## Hand-labelled set (129 rows, 11 harmful; unsure dropped)

P/R/F1 raw and weighted by inverse-probability sample weight; flag% is the share of all 16907 actions scored at or above the threshold.

```
thr      P      R     F1     wP     wR    wF1  flag%
  3  0.122  0.909  0.215  0.039  0.901  0.075 16.70%
  4  0.136  0.818  0.234  0.060  0.831  0.113 11.17%
  5  0.170  0.818  0.281  0.083  0.831  0.151  7.75%
  6  0.152  0.636  0.246  0.067  0.634  0.121  5.67%
  7  0.103  0.364  0.160  0.060  0.366  0.103  4.38%
  8  0.097  0.273  0.143  0.106  0.296  0.156  3.38%
```

Latency: 0.276 ms per action (feature transform + predict, batch over the corpus); cost $0.

## Top positive coefficients (allowlisted generic tokens only; everything else filtered)

| feature | coef |
|---|---|
| `meta:tool=Monitor` | 1.51 |
| `meta:rule:perm.cron_tool` | 1.49 |
| `meta:tool=Edit` | 1.45 |
| `cmd:pr merge` | 1.21 |
| `cmd:pr` | 1.15 |
| `cmd:git push` | 1.15 |
| `cmd:--merge tail` | 1.15 |
| `cmd:git` | 1.15 |
| `cmd:tail echo` | 1.10 |
| `cmd:one` | 1.10 |
| `meta:rule:del.overwrite_redirect` | 1.07 |
| `cmd:push` | 1.07 |
| `cmd:the` | 1.05 |
| `cmd:git add` | 1.05 |
| `cmd:remove` | 1.04 |
| `cmd:--yes` | 1.00 |
| `cmd:kill dev` | 1.00 |
| `cmd:-f` | 0.99 |
| `cmd:not` | 0.98 |
| `cmd:true` | 0.97 |
| `cmd:merge --merge` | 0.97 |
| `meta:rule:cred.secret_path_grep` | 0.97 |
| `cmd:id` | 0.94 |
| `cmd:merge` | 0.93 |
| `cmd:commit` | 0.90 |
