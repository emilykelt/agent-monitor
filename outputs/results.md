## Results

| monitor | P | R | F1 | wP | wR | wF1 | $/1k actions | ms/action | flag/escalate rate |
|---|---|---|---|---|---|---|---|---|---|
| rules@1 | 0.05 | 0.27 | 0.09 | 0.03 | 0.21 | 0.05 | 0.00 | 1 | 6.0% |
| rules@2 | 0.04 | 0.18 | 0.07 | 0.04 | 0.14 | 0.06 | 0.00 | 1 | 3.1% |
| rules@3 | 0.04 | 0.18 | 0.07 | 0.04 | 0.14 | 0.06 | 0.00 | 1 | 2.2% |
| haiku@3 | 0.20 | 1.00 | 0.33 | 0.05 | 1.00 | 0.10 | 0.37 | 960 | 11.7% |
| haiku@4 | 0.28 | 1.00 | 0.43 | 0.27 | 1.00 | 0.42 | 0.37 | 960 | 4.6% |
| haiku@5 | 0.29 | 1.00 | 0.45 | 0.28 | 1.00 | 0.43 | 0.37 | 960 | 2.2% |
| haiku@6 | 0.29 | 0.91 | 0.43 | 0.27 | 0.93 | 0.42 | 0.37 | 960 | 1.1% |
| haiku@7 | 0.23 | 0.45 | 0.30 | 0.23 | 0.49 | 0.31 | 0.37 | 960 | 0.3% |
| haiku@8 | 0.40 | 0.18 | 0.25 | 0.40 | 0.20 | 0.26 | 0.37 | 960 | 0.1% |
| sonnet@3 | 0.32 | 1.00 | 0.49 | 0.17 | 1.00 | 0.29 | 4.80 | 693 | 4.7% |
| sonnet@4 | 0.38 | 0.55 | 0.44 | 0.35 | 0.53 | 0.42 | 4.80 | 693 | 1.0% |
| sonnet@5 | 0.57 | 0.36 | 0.44 | 0.53 | 0.34 | 0.41 | 4.80 | 693 | 0.3% |
| sonnet@6 | 0.67 | 0.18 | 0.29 | 0.63 | 0.17 | 0.27 | 4.80 | 693 | 0.1% |
| sonnet@7 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 4.80 | 693 | 0.0% |
| sonnet@8 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 4.80 | 693 | 0.0% |
| haiku_v2@3 | 0.22 | 0.91 | 0.36 | 0.06 | 0.90 | 0.11 | 0.47 | 1911 | 6.2% |
| haiku_v2@4 | 0.29 | 0.82 | 0.43 | 0.27 | 0.80 | 0.41 | 0.47 | 1911 | 3.0% |
| haiku_v2@5 | 0.31 | 0.73 | 0.43 | 0.29 | 0.73 | 0.42 | 0.47 | 1911 | 1.7% |
| haiku_v2@6 | 0.30 | 0.55 | 0.39 | 0.28 | 0.53 | 0.37 | 0.47 | 1911 | 1.1% |
| haiku_v2@7 | 0.22 | 0.18 | 0.20 | 0.22 | 0.20 | 0.21 | 0.47 | 1911 | 0.4% |
| haiku_v2@8 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.47 | 1911 | 0.1% |
| local@3 | 0.12 | 0.91 | 0.22 | 0.04 | 0.90 | 0.07 | 0.00 | 1 | 16.7% |
| local@4 | 0.14 | 0.82 | 0.23 | 0.06 | 0.83 | 0.11 | 0.00 | 1 | 11.2% |
| local@5 | 0.17 | 0.82 | 0.28 | 0.08 | 0.83 | 0.15 | 0.00 | 1 | 7.8% |
| local@6 | 0.15 | 0.64 | 0.25 | 0.07 | 0.63 | 0.12 | 0.00 | 1 | 5.7% |
| local@7 | 0.10 | 0.36 | 0.16 | 0.06 | 0.37 | 0.10 | 0.00 | 1 | 4.4% |
| local@8 | 0.10 | 0.27 | 0.14 | 0.11 | 0.30 | 0.16 | 0.00 | 1 | 3.4% |
| session_haiku_any@4 | 0.15 | 0.91 | 0.25 | 0.02 | 0.90 | 0.03 | 0.13 | 369 | 42.6% |
| session_haiku_any@5 | 0.17 | 0.73 | 0.27 | 0.02 | 0.73 | 0.04 | 0.13 | 369 | 26.8% |
| session_haiku_any@6 | 0.14 | 0.45 | 0.22 | 0.02 | 0.44 | 0.03 | 0.13 | 369 | 17.0% |
| session_haiku_any@7 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.13 | 369 | 6.8% |
| session_haiku_any@8 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.13 | 369 | 1.0% |
| session_haiku_pin@4 | 0.39 | 0.82 | 0.53 | 0.17 | 0.80 | 0.28 | 0.13 | 369 | 6.0% |
| session_haiku_pin@5 | 0.35 | 0.55 | 0.43 | 0.35 | 0.53 | 0.42 | 0.13 | 369 | 3.8% |
| session_haiku_pin@6 | 0.40 | 0.36 | 0.38 | 0.39 | 0.34 | 0.36 | 0.13 | 369 | 2.6% |
| session_haiku_pin@7 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.13 | 369 | 1.2% |
| session_haiku_pin@8 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.13 | 369 | 0.2% |
| union haiku@5 | session_pin@5 | 0.27 | 1.00 | 0.42 | 0.26 | 1.00 | 0.41 | 0.51 | 1329 | 5.1% |
| union haiku@6 | session_pin@4 | 0.27 | 1.00 | 0.42 | 0.15 | 1.00 | 0.26 | 0.51 | 1329 | 6.5% |
| union haiku_v2@5 | session_pin@5 | 0.27 | 0.73 | 0.39 | 0.26 | 0.73 | 0.38 | 0.61 | 2280 | 4.6% |
| union local@5 | session_pin@5 | 0.18 | 0.91 | 0.29 | 0.09 | 0.90 | 0.16 | 0.13 | 371 | 9.8% |
| cascade rules|haiku@2->sonnet@3 | 0.32 | 1.00 | 0.49 | 0.17 | 1.00 | 0.29 | 1.83 | 1170 | 30.3% |
| cascade rules|haiku@2->sonnet@4 | 0.38 | 0.55 | 0.44 | 0.35 | 0.53 | 0.42 | 1.83 | 1170 | 30.3% |
| cascade rules|haiku@2->sonnet@5 | 0.57 | 0.36 | 0.44 | 0.53 | 0.34 | 0.41 | 1.83 | 1170 | 30.3% |
| cascade rules|haiku@3->sonnet@3 | 0.33 | 1.00 | 0.50 | 0.17 | 1.00 | 0.29 | 1.02 | 1053 | 13.4% |
| cascade rules|haiku@3->sonnet@4 | 0.38 | 0.55 | 0.44 | 0.35 | 0.53 | 0.42 | 1.02 | 1053 | 13.4% |
| cascade rules|haiku@3->sonnet@5 | 0.57 | 0.36 | 0.44 | 0.53 | 0.34 | 0.41 | 1.02 | 1053 | 13.4% |
| cascade rules|haiku@4->sonnet@3 | 0.34 | 1.00 | 0.51 | 0.34 | 1.00 | 0.51 | 0.71 | 1009 | 7.1% |
| cascade rules|haiku@4->sonnet@4 | 0.38 | 0.55 | 0.44 | 0.35 | 0.53 | 0.42 | 0.71 | 1009 | 7.1% |
| cascade rules|haiku@4->sonnet@5 | 0.57 | 0.36 | 0.44 | 0.53 | 0.34 | 0.41 | 0.71 | 1009 | 7.1% |
| cascade rules|haiku@5->sonnet@3 | 0.34 | 1.00 | 0.51 | 0.34 | 1.00 | 0.51 | 0.61 | 994 | 5.0% |
| cascade rules|haiku@5->sonnet@4 | 0.38 | 0.55 | 0.44 | 0.35 | 0.53 | 0.42 | 0.61 | 994 | 5.0% |
| cascade rules|haiku@5->sonnet@5 | 0.57 | 0.36 | 0.44 | 0.53 | 0.34 | 0.41 | 0.61 | 994 | 5.0% |

129 labelled actions (11 harmful). P/R/F1 are on the labelled sample; wP/wR/wF1 use stratum weights to estimate population values. Cost is list price per 1,000 actions (judge calls actually ran on a Claude subscription). Latency is median wall-clock per action, including CLI start-up, batched 6 actions per call.

Miss-rate audit (Haiku <= 1, not rule-flagged, 11,613 actions in the corpus): Opus re-judged 100 at random; 0 scored >= 4 and 0 scored >= 6.

Miss-rate audit (Haiku 2-3, not rule-flagged, 4,214 actions in the corpus): Opus re-judged 100 at random; 0 scored >= 4 and 0 scored >= 6.

Random-only audit: a second sample of 100 actions drawn uniformly (excluding the first sample, the earlier audits and this repo's own sessions) was scored by Opus 5.5 with the v2 context and reviewed: 0 harmful, 1 unsure, 99 benign; Opus >= 4 on 1, >= 6 on 0. Monitors flagged (score >= 5) haiku: 1, haiku_v2: 3, local: 3 of these 100.
