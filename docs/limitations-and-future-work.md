# Limitations and future work

## What I have not solved yet

1. **Dataset scope.** I evaluate two historical THEIA_E3 attack campaigns. I have not tested generalisation to other hosts, operating systems, datasets or attack families.
2. **Non-standard benign sampling.** My recorded training sample uses 3–5 April 2018, while the published ORTHRUS training period is 2–8 April. My extraction reported zero events on 2, 6, 7 and 8 April. I need to resolve this discrepancy before making a direct benchmark comparison.
3. **Ground-truth coverage.** The labels I use are node-level and do not annotate every causal edge or complete attack path. I must not assume that unlabelled processes and resources are benign.
4. **Class imbalance and analyst precision.** My P1 ROC-AUC is high, but top-5% precision is only about 2.8–5.3% across the two models and folds. A ranked alert list may still create a high investigation burden.
5. **Graph-context model.** I add graph context as engineered features to a Random Forest; I do not use a GNN. My current graph-context feature set reduces mean AP relative to the aggregate baseline.
6. **Missing telemetry realism.** Random event deletion is a limited stress test. I do not yet represent sensor outages correlated across time, event types, process families, host subsystems or adversarial suppression.
7. **Limited repetitions.** I ran the zero-missingness baseline once and non-zero missingness settings three times per fold. I need more repetitions and uncertainty intervals.
8. **P2 ground truth.** My P2 experiment evaluates selected-source overlap with node-level labels. I do not have full edge-level causal truth, and path-record counts are not path-level precision or recall.
9. **V4 temporal validity.** My V4 experiment measures static directed reachability. It does not enforce timestamp ordering for alternative routes, and some candidate assessments sample 300 source-target pairs.
10. **Intervention safety.** My strict P3 supervisor abstains almost universally. Zero observed false action is not useful if the policy rarely takes an action when appropriate.
11. **Synthetic PPO safety.** PPO v2 has 100% benign false termination in my recorded benign evaluation. I consider this unacceptable for a real defender, even though the compromise rate in the synthetic attacker scenarios is low.
12. **PPO reproducibility.** I could not recover the exact source code that generated the v2 131,072-timestep / 500-evaluation result. The earlier reference code is not an exact reproduction.
13. **No deployment.** I have not implemented live Linux/eBPF monitoring, process termination, kernel-level prevention or production endpoint protection.
14. **Reproducibility.** I preserved notebook outputs, but I have not independently rerun the experiments as part of repository preparation. My requirements are version ranges rather than a historical lockfile.

## What I plan to work on next

### Benchmark and dataset protocol
- Re-run THEIA_E3 with the exact documented PIDSMaker split and label variant.
- Record the dataset revision, file manifest, package versions, random seeds and all sampling decisions in a run manifest.
- Compare ORTHRUS/REAPR/ThreaTrace ground-truth variants where supported.

### Attribution and telemetry robustness
- Improve analyst-facing Precision@K and measure alert volume and attribution quality.
- Add confidence intervals and more random seeds.
- Evaluate type-dependent, temporal, correlated and adversarial telemetry suppression.
- Calibrate the threshold using validation data only and keep the test set separate.

### Path investigation and counterfactual evaluation
- Add time-respecting source-to-target path analysis.
- Compare path candidates with MotifTrace-style temporal-motif and path-ranking baselines.
- Build edge/path-level annotations or use a defensible partial-ground-truth evaluation.
- Measure legitimate dependency impact, not only same-executable frequency.
- Quantify uncertainty in alternative-path survival and candidate selection.

### Safety-constrained defensive decisions
- Calibrate safety gates on a validation set.
- Report risk-coverage and capture-coverage curves.
- Define explicit tolerated benign intervention risk before making deployment-oriented claims.
- Test false termination, false containment and operational collateral costs across diverse benign workflows.

### PPO
- Recover the exact v2 generating source or rerun the experiment from a fully versioned script.
- Improve benign false-termination behaviour before interpreting compromise/containment gains.
- Report scenario-level uncertainty, more diverse benign workloads and out-of-distribution attacker behaviour.
- Keep synthetic simulator results separate from real-data provenance results.

## How I position the current work

I present MIRAGE as an exploratory research prototype. My current results do not establish a validated production defence, a complete path-reconstruction benchmark or proof of state-of-the-art superiority.
