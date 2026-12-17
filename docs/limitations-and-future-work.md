# Limitations and future work

## Current limitations

1. **Dataset scope.** The empirical track studies two historical THEIA_E3 attack campaigns. Generalisation to other hosts, operating systems, datasets and attack families remains untested.
2. **Non-standard benign sampling.** The recorded training sample uses 3–5 April 2018, while the published ORTHRUS training period is 2–8 April. The extraction reported zero events on 2, 6, 7 and 8 April. This discrepancy must be resolved before a direct benchmark comparison.
3. **Ground-truth coverage.** Labels are node-level and do not annotate every causal edge or complete attack path. Unlabelled processes and resources must not automatically be assumed benign.
4. **Class imbalance and analyst precision.** The P1 ROC-AUC is high, but top-5% precision is only about 2.8–5.3% across the two models and folds. A ranked alert list may still create a high investigation burden.
5. **Graph-context model.** Graph context is added as engineered features to a Random Forest; it is not a GNN. The current graph-context feature set reduces mean AP relative to the aggregate baseline.
6. **Missing telemetry realism.** Random event deletion is a limited stress test. It does not represent sensor outages correlated across time, event types, process families, host subsystems or adversarial suppression.
7. **Limited repetitions.** The zero-missingness baseline was run once and non-zero missingness settings three times per fold. More repetitions and uncertainty intervals are required.
8. **P2 ground truth.** P2 evaluates selected-source overlap with node-level labels. It does not have full edge-level causal truth, and path-record counts are not path-level precision or recall.
9. **V4 temporal validity.** V4 measures static directed reachability. It does not enforce timestamp ordering for alternative routes, and some candidate assessments sample 300 source-target pairs.
10. **Intervention safety.** The strict P3 supervisor abstains almost universally. Zero observed false action is not useful if the policy rarely takes an action when appropriate.
11. **Synthetic PPO safety.** PPO v2 has 100% benign false termination in its recorded benign evaluation. This is unacceptable for a real defender, even though the compromise rate in the synthetic attacker scenarios is low.
12. **PPO reproducibility.** The exact source code that generated the v2 131,072-timestep / 500-evaluation result was not recovered. The included earlier reference code is not an exact reproduction.
13. **No deployment.** The repository does not implement live Linux/eBPF monitoring, process termination, kernel-level prevention or production endpoint protection.
14. **Reproducibility.** Notebook outputs are preserved; the experiments have not been independently rerun as part of repository preparation. Requirements are version ranges rather than a historical lockfile.

## Future work

### Benchmark and dataset protocol
- Re-run THEIA_E3 with the exact documented PIDSMaker split and label variant.
- Record the dataset revision, file manifest, package versions, random seeds and all sampling decisions in a run manifest.
- Compare ORTHRUS/REAPR/ThreaTrace ground-truth variants where supported.

### Attribution and telemetry robustness
- Improve analyst-facing Precision@K and measure alert volume/quality of attribution.
- Add confidence intervals and more random seeds.
- Evaluate type-dependent, temporal, correlated and adversarial telemetry suppression.
- Calibrate the threshold using validation data only and report test-set separation.

### Path investigation and counterfactual evaluation
- Add time-respecting source-to-target path analysis.
- Compare path candidates with MotifTrace-style temporal-motif and path-ranking baselines.
- Build edge/path-level annotations or use a defensible partial-ground-truth evaluation.
- Measure legitimate dependency impact, not only same-executable frequency.
- Quantify uncertainty in alternative-path survival and candidate selection.

### Safety-constrained defensive decisions
- Calibrate safety gates on a validation set.
- Report risk-coverage and capture-coverage curves.
- Define explicit tolerated benign intervention risk before deployment-oriented claims.
- Test false termination, false containment and operational collateral costs across diverse benign workflows.

### PPO
- Recover the exact v2 generating source or rerun the experiment from a fully versioned script.
- Improve benign false-termination behaviour before interpreting compromise/containment gains.
- Report scenario-level uncertainty, more diverse benign workloads and out-of-distribution attacker behaviour.
- Keep synthetic simulator results separate from real-data provenance results.

## Research positioning

The current evidence should be presented as an exploratory research prototype. The project is not yet a validated production defence, a complete path-reconstruction benchmark or proof of state-of-the-art superiority.
