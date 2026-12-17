# MIRAGE experimental results

This document records the current reported results. It is a summary of experiment outputs, not a substitute for the original prediction files, run manifests, or raw logs.

## P1 — Cross-campaign attribution

### Mean results

| Metric | Aggregate-feature RF | Graph-context RF |
|---|---:|---:|
| AP | 0.5047 | 0.3821 |
| ROC-AUC | 0.9402 | 0.9606 |
| F1 | 0.1228 | 0.1152 |
| Balanced accuracy | 0.8191 | 0.8196 |
| Precision@5% | 0.0405 | 0.0408 |
| Recall@5% | 0.7029 | 0.7271 |
| Benign process FPR | 0.002577 | 0.000825 |

### Fold-level results

| Fold | Configuration | AP | ROC-AUC | F1 | Balanced accuracy | P@5% | R@5% |
|---|---|---:|---:|---:|---:|---:|---:|
| Browser → Firefox | Aggregate | 0.559902 | 0.940740 | 0.061758 | 0.790820 | 0.052632 | 0.586207 |
| Browser → Firefox | Graph context | 0.432586 | 0.939332 | 0.063123 | 0.784457 | 0.051084 | 0.568966 |
| Firefox → Browser | Aggregate | 0.449589 | 0.939687 | 0.183761 | 0.847291 | 0.028329 | 0.819672 |
| Firefox → Browser | Graph context | 0.331569 | 0.981786 | 0.167300 | 0.854679 | 0.030595 | 0.885246 |

### Missing telemetry

| Random event deletion | Aggregate AP | Graph-context AP |
|---:|---:|---:|
| 0% | 0.5047 | 0.3821 |
| 15% | 0.3234 | 0.2259 |
| 30% | 0.1805 | 0.1096 |
| 50% | 0.0897 | 0.0656 |
| 70% | 0.0402 | 0.0364 |

Baseline repetitions and non-zero deletion repetitions were limited; confidence intervals were not established in the recorded summary.

## P2 — Resource-mediated path analysis

| Fold | K=10 | K=25 | K=50 |
|---|---:|---:|---:|
| Browser → Firefox labelled-source precision | 1.00 | 0.76 | 0.48 |
| Firefox → Browser labelled-source precision | 0.00 | 0.32 | 0.64 |

The run generated 716 deduplicated path records in the first fold and 25,329 in the second. These are path-record counts, not counts of confirmed malicious paths.

## V4 — Static graph removal

| Candidate | Evaluated pairs | Disconnected | Disconnection |
|---|---:|---:|---:|
| 284406 | 300 / 646 | 298 | 99.33% |
| 284529 | 1 | 0 | 0% |
| 284578 | 68 | 68 | 100% |
| 216374 | 2 | 1 | 50% |
| 216473 | 3 | 0 | 0% |
| 216760 | 8 | 4 | 50% |
| 216784 | 10 | 5 | 50% |
| 216834 | 12 | 6 | 50% |
| 216932 | 6 | 0 | 0% |
| 216933 | 300 / 25,287 | 300 | 100% |

For candidates 284406 and 216933, the denominator shown as the first number is the sampled set, not the complete available pair set.

## P3 — Intervention safety gate

| Policy | Malicious-process capture | Benign false-action rate | Abstention |
|---|---:|---:|---:|
| No supervisor | 0.760096 | 0.000825 | 0 |
| Heuristic gate | 0.667390 | 0.000515 | 0 |
| Strict supervisor | 0.010638 | 0 | 0.977583 |

At 30% missing events, capture was 0.361919 with no supervisor, 0.279418 with the heuristic gate, and 0 with the strict supervisor; the strict supervisor abstained 100%.

## Separate PPO simulator

| Measure | Reported value |
|---|---:|
| Training timesteps | 131,072 |
| Parallel environments | 8 |
| Episode horizon | 45 |
| Evaluation episodes | 500 |
| Compromise | 2.5% |
| Containment | 72.5% |
| Attacker survival | 25% |
| Benign false termination | 100% |

The PPO evaluation is synthetic. The 100% benign false-termination result is a major safety limitation.

## Summary-derived figures

These SVG charts were created from the recorded summary values for easier inspection. They are not the original notebook-generated plot files:

- [P1 mean metrics](../results/figures/p1_mean_metrics.svg)
- [Missing-telemetry AP](../results/figures/missing_telemetry_ap.svg)
- [P2 source-selection precision](../results/figures/p2_source_selection_precision.svg)
- [P3 safety trade-off](../results/figures/p3_safety_tradeoff.svg)
- [V4 static disconnection](../results/figures/v4_static_disconnection.svg)

## Interpretation

Do not combine AP, source-label precision, graph disconnection, malicious-process capture, and PPO compromise into one composite score. They evaluate different tasks and use different units of analysis.
